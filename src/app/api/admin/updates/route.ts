import { NextResponse } from "next/server";

import { requireAdminSession } from "@/lib/auth/admin";

export async function POST(request: Request) {
  const sessionResult = await requireAdminSession(request);

  if (sessionResult instanceof Response) {
    return sessionResult;
  }

  return NextResponse.json(
    { error: "Upstream update checks are disabled on this fork." },
    { status: 404 },
  );
}
