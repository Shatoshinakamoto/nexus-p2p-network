/**
 * App.tsx -- the window: a sidebar (role switch, pages) and the page area with its header and message bar.
 *
 * Purpose: phase R1 of docs/restructure/desktop-visibility-and-redesign.md (the first page's features in the approved
 * look, mockup of 2026-11-16) and R2 (Containers and logs, Gateway overview, Live jobs, Audit log; live Start log).
 * Trust boundary: none of its own; pages talk to Rust through ipc.ts. All text is rendered as React text (CWE-79).
 * Security: the header's Start and Stop run the same allow-listed `compose` command as the Setup page; nothing here
 * reaches the network or the file system directly (Tauri capabilities allow only the app's own commands).
 * Dependencies: react 19.3.1, lucide-react 1.66.0 (icons as inline SVG, no remote assets), the app's ui components.
 */
import { useCallback, useEffect, useState } from "react";
import {
  Activity, Bot, Boxes, Cable, ChartColumn, ClipboardList, FlaskConical, Network, Route, Settings2, Target, GitBranch,
  Globe, HardDrive, House, KeyRound, LayoutDashboard, ListChecks, Moon, NotebookPen, Server, Settings, Clock,
  ShieldCheck, SlidersHorizontal, SquareCode, SquareTerminal, Sun, UserRound, Wrench, Library, Receipt, Search,
  type LucideIcon,
} from "lucide-react";
import * as ipc from "./ipc.ts";
import { useApp } from "./state.tsx";
import { useTheme } from "./theme.tsx";
import { pageDef, pagesFor, resolvePage, ROLES, type PageId, type Role } from "./view.ts";
import { liveCompose } from "./live.ts";
import { hiddenCount, LEVEL_KEY, readLevel, sidebarGroups, type Level } from "./easy.ts";
import { SearchBox } from "./components/SearchBox.tsx";
import { Button, HintProvider, Notice, cx } from "./components/ui/index.tsx";
import { ConfirmProvider } from "./components/ui/confirm.tsx";
import { SetupPage } from "./pages/Setup.tsx";
import { AccountPage } from "./pages/Account.tsx";
import { NodesPage } from "./pages/Nodes.tsx";
import { KeysPage } from "./pages/Keys.tsx";
import { HomePage, PlannedPage, SettingsPage } from "./pages/Other.tsx";
import { ContainersPage } from "./pages/Containers.tsx";
import { ConnectivityPage } from "./pages/Connectivity.tsx";
import { ModelsPage } from "./pages/Models.tsx";
import { ActivityPage } from "./pages/Activity.tsx";
import { SecurityPage } from "./pages/Security.tsx";
import { NetworkPage } from "./pages/Network.tsx";
import { HostingPage } from "./pages/Hosting.tsx";
import { SharedPagesPage } from "./pages/SharedPages.tsx";
import { FilesPage } from "./pages/Files.tsx";
import { AuditPage, CatalogPage, JobsPage, OverviewPage, ToolsPage } from "./pages/Gateway.tsx";
import { UsagePage } from "./pages/Usage.tsx";
import { PaymentsPage } from "./pages/Payments.tsx";
import { CodingAgentsPage } from "./pages/CodingAgents.tsx";
import { AgentRunsPage, ExperimentalPage, ExplainPage, FederationPage, GatewaySettingsPage, MissionsPage } from "./pages/Insight.tsx";
import { WaitDagPhysicsCard } from "./components/WaitDagPhysicsCard.tsx";
import { OpenLifeCanaryCard } from "./components/OpenLifeCanaryCard.tsx";
import { HardwareKvSwarmCard } from "./components/HardwareKvSwarmCard.tsx";

type WaitsPanelView = "all" | "waits" | "safety" | "hardware";

const ICONS: Record<PageId, LucideIcon> = {
  home: House, overview: LayoutDashboard, usage: ChartColumn, payments: Receipt, jobs: ListChecks, audit: ClipboardList, tools: Wrench, catalog: Library, explain: Route, agents: Bot, missions: Target, federation: Network, experimental: FlaskConical, gwsettings: Settings2, activity: Activity, files: GitBranch, models: Boxes, coding: SquareCode, nodes: Server, keys: KeyRound, network: Globe, pages: NotebookPen, hosting: HardDrive, connectivity: Cable, waits: Clock,
  security: ShieldCheck, containers: SquareTerminal, account: UserRound, setup: SlidersHorizontal, settings: Settings,
};
const ROLE_LABEL: Record<Role, [string, string]> = {
  node: ["Node", "Lend this computer to a gateway somewhere else."],
  both: ["Both", "Run a node with its own gateway on this computer."],
  gateway: ["Gateway", "Run only a gateway that other computers' nodes join."],
};

/** The P2P-AI logo with the desktop badge (built by branding/make_icons.py into public/logo.png). Decorative: the
 *  app name sits next to it, so alt is empty. Same-origin file, allowed by the CSP's img-src 'self'. */
function Logo() {
  return <img src="/logo.png" width={28} height={28} alt="" className="shrink-0" />;
}

/** The stored view level; storage can be unavailable, which means the simple view. */
function storedLevel(): Level {
  try { return readLevel(localStorage.getItem(LEVEL_KEY)); } catch { return "simple"; }
}

function Shell() {
  const app = useApp();
  const { pref, theme, setPref } = useTheme();
  const [page, setPage] = useState<PageId>("setup");
  const [waitsView, setWaitsView] = useState<WaitsPanelView>("all");
  const shown = resolvePage(app.role, page);
  const go = (p: PageId) => { setPage(p); app.clearNotice(); };
  const def = pageDef(shown);
  const [level, setLevelState] = useState<Level>(storedLevel);
  const setLevel = useCallback((l: Level) => {
    setLevelState(l);
    try { localStorage.setItem(LEVEL_KEY, l); } catch { /* not stored: the choice lasts until the window closes */ }
  }, []);
  const [searching, setSearching] = useState(false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== "k") return;
      e.preventDefault();
      // SECURITY: never opens over a confirmation, so a question that guards an action stays in front (NIST AC-3).
      if (!document.querySelector("dialog[open]")) setSearching(true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // The Docker and Ollama check runs once when the window opens (and again on every Open, in Setup).
  useEffect(() => {
    void ipc.checkHost().then((h) => { if (h.ok) app.setHost(h.value); });
  }, []);

  // Start and Stop stream Docker's lines into the shared live log (redesign R2); the message bar says where to look.
  // `composeRuns` counts finished Start and Stop runs; Home is keyed on it, so its container table reads again after one
  // (found in the R2 window check on the PC: Home still said 0 of 0 after Start).
  const [composeRuns, setComposeRuns] = useState(0);
  const compose = async (action: "start" | "stop") => {
    app.say(`${action === "start" ? "Starting" : "Stopping"}. Docker's output is in the live log on Setup.`);
    const ok = await liveCompose(app, action);
    setComposeRuns((n) => n + 1);
    if (ok) app.say(`${action === "start" ? "Started" : "Stopped"}. The output is in the live log on Setup.`);
    else if (app.dir.trim()) app.say("Docker finished with an error; the live log on Setup shows what it said.");
  };

  const pages = pagesFor(app.role);
  const hidden = hiddenCount(app.role, level, shown);
  const navButton = (p: (typeof pages)[number]) => {
    const Icon = ICONS[p.id];
    const on = p.id === shown;
    return (
      <button
        key={p.id}
        type="button"
        aria-current={on ? "page" : undefined}
        onClick={() => go(p.id)}
        className={cx("flex min-h-9 w-full cursor-pointer items-center gap-2.5 rounded-lg border-0 px-2.5 text-left text-sm",
          on ? "bg-accent-soft font-semibold text-accent" : "bg-transparent text-fg hover:bg-hover")}
      >
        <Icon size={18} strokeWidth={1.8} aria-hidden="true" />
        <span className="flex-1">{p.label}</span>
        {!p.built && <span className="text-[11px] font-normal text-muted">soon</span>}
      </button>
    );
  };

  return (
    <div className="flex min-h-screen flex-wrap bg-bg text-fg">
      {/* Side by side (800 px and wider) the sidebar keeps to the window's height and scrolls on its own, so a long page
          list never makes a short page taller; stacked on a narrow window it flows with the page. */}
      <aside className="box-border flex max-w-full flex-[1_1_236px] flex-col gap-4 border-r border-line bg-side px-3 py-4 min-[800px]:sticky min-[800px]:top-0 min-[800px]:h-screen min-[800px]:self-start min-[800px]:overflow-y-auto">
        <div className="flex items-center gap-2.5 px-2 py-1">
          <Logo />
          <div className="flex flex-col">
            <span className="text-[15px] font-bold">NEXUS P2P</span>
            <span className="text-xs text-muted">Desktop</span>
          </div>
        </div>

        <div className="flex flex-col gap-1.5">
          <span className="px-1 text-xs font-medium text-muted">What this computer does</span>
          <div role="radiogroup" aria-label="What this computer does" className="flex gap-1 rounded-lg bg-well p-1">
            {ROLES.map((r) => (
              <button
                key={r}
                type="button"
                role="radio"
                aria-checked={app.role === r}
                title={ROLE_LABEL[r][1]}
                onClick={() => app.setRole(r)}
                className={cx("min-h-8 flex-1 cursor-pointer rounded-md border-0 px-1 text-xs font-medium",
                  app.role === r ? "bg-panel text-fg shadow-sm" : "bg-transparent text-muted")}
              >
                {ROLE_LABEL[r][0]}
              </button>
            ))}
          </div>
        </div>

        <div className={cx("flex items-center gap-2 rounded-lg px-2.5 py-2 text-[13px] font-medium", app.list ? "bg-ok-soft text-ok" : "bg-well text-muted")}>
          <span className={cx("size-2 rounded-full", app.list ? "bg-ok" : "bg-muted")} aria-hidden="true" />
          <span className="min-w-0 truncate">{app.list ? "Setup folder open" : "No setup folder open"}</span>
        </div>

        <button type="button" onClick={() => setSearching(true)} title="Find a page or a task (Ctrl+K)" className="flex min-h-9 w-full cursor-pointer items-center gap-2.5 rounded-lg border border-line bg-panel px-2.5 text-left text-[13px] text-muted hover:bg-hover">
          <Search size={16} aria-hidden="true" /><span className="flex-1">Search</span><kbd className="font-sans text-xs">Ctrl K</kbd>
        </button>

        <nav aria-label="Pages" className="flex flex-col gap-3">
          {sidebarGroups(app.role, level, shown).map((g) => (
            <div key={g.label} role="group" aria-label={g.label} className="flex flex-col gap-0.5">
              <span aria-hidden="true" className="px-2.5 pb-0.5 text-xs font-medium text-muted">{g.label}</span>
              {g.pages.map(navButton)}
            </div>
          ))}
          {(level === "all" || hidden > 0) && (
            <button type="button" onClick={() => setLevel(level === "all" ? "simple" : "all")} className="min-h-8 cursor-pointer rounded-lg border-0 bg-transparent px-2.5 text-left text-xs text-muted underline hover:text-fg">
              {level === "all" ? "Fewer pages" : `${hidden} more page${hidden === 1 ? "" : "s"}`}
            </button>
          )}
        </nav>
        <div className="mt-auto flex flex-col gap-0.5 border-t border-line pt-3">{pages.filter((p) => p.bottom).map(navButton)}</div>
      </aside>

      <main className="box-border flex min-w-0 flex-[999_1_560px] flex-col gap-5 px-7 pb-8 pt-5">
        {/* The title block takes the free width (and wraps its own text), so a long page description never pushes the
            header buttons onto a second line (found in the R2 window check). */}
        <header className="flex flex-wrap items-center gap-3">
          <div className="flex min-w-[240px] flex-1 flex-col gap-0.5">
            <h1 className="m-0 text-[22px] font-bold tracking-tight">{def.label}</h1>
            <p className="m-0 text-[13px] text-muted">{def.sub}</p>
          </div>
          <Button onClick={() => void compose("start")} disabled={!app.dir.trim()} title="Start this setup's containers">Start</Button>
          <Button onClick={() => void compose("stop")} disabled={!app.dir.trim()} title="Stop this setup's containers">Stop</Button>
          <Button onClick={() => setPref(theme === "dark" ? "light" : "dark")} aria-label="Switch light and dark theme" title={`Theme: ${pref}`}>
            {theme === "dark" ? <Sun size={16} aria-hidden="true" /> : <Moon size={16} aria-hidden="true" />}
            {theme === "dark" ? "Light" : "Dark"}
          </Button>
        </header>

        {app.notice && <Notice kind={app.notice.kind} text={app.notice.text} onClose={app.clearNotice} />}

        {shown === "setup" && <SetupPage />}
        {shown === "nodes" && <NodesPage />}
        {shown === "keys" && <KeysPage />}
        {shown === "home" && <HomePage key={composeRuns} go={go} />}
        {shown === "settings" && <SettingsPage pref={pref} setPref={setPref} level={level} setLevel={setLevel} />}
        {shown === "account" && <AccountPage go={go} />}
        {shown === "containers" && <ContainersPage />}
        {shown === "connectivity" && <ConnectivityPage />}
        {shown === "models" && <ModelsPage />}
        {shown === "activity" && <ActivityPage go={go} />}
        {shown === "security" && <SecurityPage go={go} />}
        {shown === "network" && <NetworkPage go={go} />}
        {shown === "pages" && <SharedPagesPage />}
        {shown === "hosting" && <HostingPage />}
        {shown === "files" && <FilesPage go={go} />}
        {shown === "overview" && <OverviewPage />}
        {shown === "usage" && <UsagePage />}
        {shown === "payments" && <PaymentsPage />}
        {shown === "coding" && <CodingAgentsPage />}
        {shown === "jobs" && <JobsPage />}
        {shown === "audit" && <AuditPage />}
        {shown === "tools" && <ToolsPage />}
        {shown === "catalog" && <CatalogPage />}
        {shown === "explain" && <ExplainPage />}
        {shown === "agents" && <AgentRunsPage />}
        {shown === "waits" && (
          <section aria-label="Agent waits and safety" className="flex flex-col gap-5">
            <div role="radiogroup" aria-label="Agent waits and safety view" className="flex flex-wrap gap-2">
              {(
                [
                  ["all", "All panels"],
                  ["waits", "WaitDAG & physics"],
                  ["safety", "OpenLife & safety"],
                  ["hardware", "Dual-lane & KV advisor"],
                ] as const
              ).map(([id, label]) => (
                <Button
                  key={id}
                  role="radio"
                  aria-checked={waitsView === id}
                  variant={waitsView === id ? "primary" : "default"}
                  onClick={() => setWaitsView(id)}
                >
                  {label}
                </Button>
              ))}
            </div>
            {(waitsView === "all" || waitsView === "waits") && <WaitDagPhysicsCard />}
            {(waitsView === "all" || waitsView === "safety") && <OpenLifeCanaryCard />}
            {(waitsView === "all" || waitsView === "hardware") && <HardwareKvSwarmCard />}
          </section>
        )}
        {shown === "missions" && <MissionsPage />}
        {shown === "federation" && <FederationPage />}
        {shown === "experimental" && <ExperimentalPage />}
        {shown === "gwsettings" && <GatewaySettingsPage />}
        {!def.built && <PlannedPage id={shown} go={go} />}
      </main>
      {searching && <SearchBox role={app.role} onGo={go} onClose={() => setSearching(false)} />}
    </div>
  );
}

export function App() {
  return (
    <HintProvider>
      <ConfirmProvider>
        <Shell />
      </ConfirmProvider>
    </HintProvider>
  );
}
