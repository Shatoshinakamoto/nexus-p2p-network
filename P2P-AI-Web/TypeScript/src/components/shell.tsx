"use client";
import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Bot, Boxes, MessageSquare, FolderKanban, FlaskConical, Cpu, BarChart3, KeyRound, LayoutDashboard, Server, Users, LogOut, ShieldCheck, Rocket, PackageOpen, Menu, X } from "lucide-react";
import { api, setCsrf, type Me } from "@/lib/client";
import { MeContext } from "./session";
import { Bar } from "./ui";

const userNav = [
  { href: "/app/welcome", label: "Getting started", icon: Rocket },
  { href: "/app", label: "Chat", icon: MessageSquare },
  { href: "/app/projects", label: "Projects", icon: FolderKanban },
  { href: "/app/workspaces", label: "Workspaces", icon: Boxes },
  { href: "/app/runs", label: "Agent runs", icon: Bot },
  { href: "/app/experimental", label: "Experimental", icon: FlaskConical },
  { href: "/app/results", label: "Results", icon: PackageOpen },
  { href: "/app/join", label: "Join the network", icon: Cpu },
  { href: "/app/usage", label: "Usage", icon: BarChart3 },
  { href: "/app/keys", label: "API keys", icon: KeyRound },
  { href: "/app/security", label: "Security", icon: ShieldCheck },
];
const adminNav = [
  { href: "/app/admin", label: "Overview", icon: LayoutDashboard },
  { href: "/app/admin/peers", label: "Peers & models", icon: Server },
  { href: "/app/admin/users", label: "Users & caps", icon: Users },
  { href: "/app/admin/gateway", label: "Gateway", icon: Server },
  { href: "/app/admin/network", label: "Decentralized network", icon: Server },
];

export default function Shell({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  // Phone layout: below the md breakpoint the sidebar is a menu opened from a top bar.
  const [menuOpen, setMenuOpen] = useState(false);
  const router = useRouter();
  const path = usePathname();

  const refresh = useCallback(async () => {
    try {
      const m = await api<Me>("/api/auth/me");
      setCsrf(m.csrf);
      setMe(m);
    } catch {
      router.replace("/login");
    }
  }, [router]);
  useEffect(() => { void refresh(); }, [refresh]);

  if (!me) return <div className="grid h-screen place-items-center text-slate-400">Loading…</div>;
  const nav = me.user.role === "admin" ? [...userNav, ...adminNav] : userNav;
  const l = me.limits;

  return (
    <MeContext.Provider value={{ me, refresh }}>
      <div className="flex h-screen flex-col md:flex-row">
        <header className="flex shrink-0 items-center justify-between border-b border-white/10 bg-black/20 px-3 py-2 md:hidden">
          <Link href="/" className="flex items-center gap-2 text-base font-semibold">
            <img src="/logo.png" alt="" width={24} height={24} className="shrink-0" />
            <span>NEXUS P2P Network</span>
          </Link>
          <button type="button" aria-label={menuOpen ? "Close menu" : "Open menu"} aria-expanded={menuOpen} aria-controls="app-sidebar" className="rounded p-2 hover:bg-white/10" onClick={() => setMenuOpen((v) => !v)}>
            {menuOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </header>
        <aside id="app-sidebar" className={`${menuOpen ? "flex" : "hidden"} min-h-0 flex-1 flex-col overflow-y-auto border-r border-white/10 bg-black/20 p-3 md:flex md:w-60 md:flex-none md:shrink-0`}>
          <Link href="/" className="mb-4 hidden items-center gap-2.5 px-2 text-lg font-semibold md:flex">
            <img src="/logo.png" alt="" width={28} height={28} className="shrink-0" />
            <span>NEXUS P2P Network</span>
          </Link>
          <nav className="flex-1 space-y-1" aria-label="Main">
            {nav.map((n) => (
              <Link key={n.href} href={n.href} onClick={() => setMenuOpen(false)} className={`flex items-center gap-2 rounded-lg px-2 py-1.5 text-sm ${path === n.href ? "bg-indigo-500/20 text-white" : "text-slate-300 hover:bg-white/5"}`}>
                <n.icon size={16} /> {n.label}
              </Link>
            ))}
          </nav>
          <div className="mt-3 space-y-2 border-t border-white/10 pt-3 text-xs text-slate-400">
            <Bar value={l.monthlyTokensUsed} max={l.monthlyTokenCap} label="Monthly tokens" />
            <div className="flex items-center justify-between">
              <span className="truncate" title={me.user.email}>{me.user.name} · {me.user.role}</span>
              <button aria-label="Sign out" className="rounded p-1 hover:bg-white/10" onClick={async () => { await api("/api/auth/logout", { method: "POST", body: {} }); router.replace("/login"); }}>
                <LogOut size={14} />
              </button>
            </div>
          </div>
        </aside>
        <main className={`${menuOpen ? "hidden" : ""} min-h-0 min-w-0 flex-1 overflow-y-auto md:block`}>
          {me.mfa?.required && !me.mfa.enabled ? (
            <div role="status" className="border-b border-amber-400/30 bg-amber-500/10 px-6 py-2 text-sm text-amber-200">
              Admin features need two-factor authentication. <Link href="/app/security" className="underline">Turn it on</Link>.
            </div>
          ) : null}
          {children}
        </main>
      </div>
    </MeContext.Provider>
  );
}
