const NextResponse = Response;
import { getAuthenticatedUser, isAuthConfigured } from "../../../../lib/auth.ts";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const user = getAuthenticatedUser(request);
  return NextResponse.json(
    {
      authenticated: user !== null,
      configured: isAuthConfigured(),
      user: user ? { email: user.email, displayName: user.displayName } : null,
    },
    { headers: { "cache-control": "no-store" } },
  );
}