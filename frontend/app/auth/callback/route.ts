import { NextResponse } from "next/server";
import { createSupabaseServerClient } from "@/lib/supabase/server";

export async function GET(request: Request) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const nextPath = url.searchParams.get("next") ?? "/?create_key=1";
  let destination = new URL("/?create_key=1", url.origin);
  try {
    const requestedDestination = new URL(nextPath, url.origin);
    if (nextPath.startsWith("/") && requestedDestination.origin === url.origin) {
      destination = requestedDestination;
    }
  } catch {
    destination = new URL("/?create_key=1", url.origin);
  }

  if (!code) {
    return NextResponse.redirect(new URL("/?auth_error=1", url.origin));
  }

  try {
    const supabase = await createSupabaseServerClient();
    const { error } = await supabase.auth.exchangeCodeForSession(code);
    if (error) {
      console.error("Supabase OAuth callback failed:", error);
      return NextResponse.redirect(new URL("/?auth_error=1", url.origin));
    }

    return NextResponse.redirect(destination);
  } catch (error) {
    console.error("Unable to complete Supabase OAuth callback:", error);
    return NextResponse.redirect(new URL("/?auth_error=1", url.origin));
  }
}
