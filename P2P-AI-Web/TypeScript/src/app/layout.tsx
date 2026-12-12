// Root layout for every page.
// SECURITY: pages are rendered per request (connection() below) so Next.js can stamp each response's
// scripts with the CSP nonce that src/proxy.ts generated for it. A page pre-rendered at build time would
// carry no nonce and be blocked by the strict policy (CWE-79 defense; see docs/features/content-security-policy.md).
import type { Metadata } from "next";
import { connection } from "next/server";
import "./globals.css";

export const metadata: Metadata = {
  title: "NEXUS P2P Network",
  description: "Chat with models served by a community-powered, 4-cluster distributed inference network.",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Opts the whole tree into dynamic rendering (the nonce exists only at request time).
  await connection();
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
