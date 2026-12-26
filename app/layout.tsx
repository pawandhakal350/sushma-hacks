import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "HUNTERX — Command Center",
  description: "Free, zero-Docker AI cybersecurity platform.",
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
