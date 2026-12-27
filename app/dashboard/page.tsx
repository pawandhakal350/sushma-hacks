import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import CommandCenter from "@/components/CommandCenter";
import { getAuthenticatedUserFromToken, SESSION_COOKIE } from "@/lib/auth";

export default async function DashboardPage() {
  const cookieStore = await cookies();
  const user = getAuthenticatedUserFromToken(cookieStore.get(SESSION_COOKIE)?.value ?? null);
  if (!user) redirect("/sign-in?next=%2Fdashboard");
  return <CommandCenter accountName={user.displayName} />;
}