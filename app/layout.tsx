import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "HUNTERX — A living network",
  description: "Trace application paths, inspect HUNTER findings, and review GUARDIAN virtual patches.",
  referrer: "strict-origin-when-cross-origin",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
