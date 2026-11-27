import { createHash, randomBytes } from "node:crypto";
import { NextResponse } from "next/server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { createSupabaseServerClient } from "@/lib/supabase/server";

export async function POST() {
  let supabase;
  try {
    supabase = await createSupabaseServerClient();
  } catch (error) {
    console.error("API key generation is not configured:", error);
    return NextResponse.json(
      { error: "API key generation is not configured." },
      { status: 503 },
    );
  }

  const { data, error: authError } = await supabase.auth.getUser();
  if (authError || !data.user) {
    return NextResponse.json({ error: "Sign in before generating an API key." }, { status: 401 });
  }

  const apiKey = `plp_live_${randomBytes(32).toString("hex")}`;
  const keyHash = createHash("sha256").update(apiKey).digest("hex");
  const keyPrefix = apiKey.slice(0, 16);
  let admin;
  try {
    admin = createSupabaseAdminClient();
  } catch (error) {
    console.error("API key storage is not configured:", error);
    return NextResponse.json(
      { error: "API key storage is not configured." },
      { status: 503 },
    );
  }
  const { error: insertError } = await admin.from("api_keys").insert({
    user_id: data.user.id,
    key_hash: keyHash,
    key_prefix: keyPrefix,
    plan_tier: "sandbox",
  });

  if (insertError) {
    console.error("Unable to persist the generated API key:", insertError);
    return NextResponse.json({ error: "Unable to save the API key." }, { status: 500 });
  }

  return NextResponse.json({ api_key: apiKey, key_prefix: keyPrefix }, { status: 201 });
}
