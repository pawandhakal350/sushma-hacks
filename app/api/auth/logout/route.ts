const NextResponse = Response;
import { clearSessionCookie, isSameOriginRequest } from "../../../../lib/auth.ts";

export async function POST(request: Request) {
  if (!isSameOriginRequest(request)) {
    return NextResponse.json({ error: "Request origin is not allowed." }, { status: 403 });
  }
  const response = new NextResponse(null, { status: 204 });
  response.headers.set("set-cookie", clearSessionCookie());
  response.headers.set("cache-control", "no-store");
  return response;
}