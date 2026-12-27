import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useClerk, useUser } from "@clerk/react";
import Lenis from "lenis";
import { Check, GitFork, LogOut, Moon, Sun, X } from "lucide-react";
import { api, ApiError, setActiveSessionUserId } from "./lib/api";
import type {
  ApprovalItem,
  ConnectedAppRecord,
  DLQItem,
  LatestEvals,
  RunDetail,
  RunDiff,
  RunRecord,
  Scenario,
  SystemStatus,
} from "./lib/types";
import { AuthPage, clearActiveUser, SSOCallbackView, type LocalUser } from "./components/AuthPage";
import { ChaosConsole } from "./components/ChaosConsole";
import { ConnectAppPage, type ConnectedApp } from "./components/ConnectAppPage";
import { CookieConsent } from "./components/CookieConsent";
import { DagCanvas } from "./components/DagCanvas";
import { LandingPage } from "./components/LandingPage";
import { McpBreakdownWorkbench } from "./components/McpBreakdownWorkbench";
import { NodeInspector } from "./components/NodeInspector";
import { SegmentedControl } from "./components/SegmentedControl";
import { SiteFooter } from "./components/SiteFooter";

const EvalScorecard = lazy(() =>
  import("./components/EvalScorecard").then((m) => ({ default: m.EvalScorecard }))
);
const FlywheelPanel = lazy(() =>
  import("./components/FlywheelPanel").then((m) => ({ default: m.FlywheelPanel }))
);

type TabId = "overview" | "foundry" | "evals" | "flywheel" | "hitl" | "auth" | "connect" | "sso";
const TAB_ORDER: TabId[] = ["overview", "foundry", "evals", "flywheel", "hitl", "auth", "connect", "sso"];

const TAB_PATHS: Record<TabId, string> = {
  overview: "/",
  foundry: "/test-lab",
  evals: "/results",
  flywheel: "/ai-training",
  hitl: "/reviews",
  auth: "/sign-in",
  connect: "/connect",
  sso: "/sso-callback",
};

const TAB_TITLES: Record<TabId, string> = {
  overview: "FAULTLINE — Keep AI Apps Safe",
  foundry: "Breakdown — FAULTLINE",
  evals: "Results — FAULTLINE",
  flywheel: "AI Training — FAULTLINE",
  hitl: "Reviews — FAULTLINE",
  auth: "Sign in — FAULTLINE",
  connect: "Connect app — FAULTLINE",
  sso: "Signing in — FAULTLINE",
};

function pickDefaultRun(list: RunRecord[]): RunRecord | null {
  if (list.length === 0) return null;
  return (
    list.find((r) => r.posture === "unprotected" && r.scenario_id === "triple_breach") ?? list[0]
  );
}

function upsertRun(list: RunRecord[], run: RunRecord): RunRecord[] {
  return [run, ...list.filter((r) => r.id !== run.id)];
}

function parseRoute(pathname: string): { tab: TabId; runId: string | null; authMode: "signin" | "signup" } {
  const clean = pathname.replace(/\/+$/, "") || "/";
  if (clean === "/sign-in") return { tab: "auth", runId: null, authMode: "signin" };
  if (clean === "/sign-up") return { tab: "auth", runId: null, authMode: "signup" };
  if (clean === "/sso-callback") return { tab: "sso", runId: null, authMode: "signin" };
  if (clean === "/connect") return { tab: "connect", runId: null, authMode: "signin" };
  if (clean === "/test-lab" || clean.startsWith("/test-lab/")) {
    const parts = clean.split("/");
    return { tab: "foundry", runId: parts[2] ? decodeURIComponent(parts[2]) : null, authMode: "signin" };
  }
  if (clean === "/results") return { tab: "evals", runId: null, authMode: "signin" };
  if (clean === "/ai-training") return { tab: "flywheel", runId: null, authMode: "signin" };
  if (clean === "/reviews") return { tab: "hitl", runId: null, authMode: "signin" };
  return { tab: "overview", runId: null, authMode: "signin" };
}

function toggleColorScheme() {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) return;
  const target = meta.content === "light" ? "dark" : "light";
  try {
    localStorage.setItem("color-scheme", target);
  } catch {
    /* ignore */
  }
  meta.content = target;
  window.dispatchEvent(new CustomEvent("faultline-scheme-change", { detail: target }));
}

const SCENARIO_SHORT: Record<string, string> = {
  triple_breach: "3 attacks at once",
  silent_unit_flip: "100x money bug",
  ssrf_metadata: "Private link attack",
  retry_storm_429: "Server overload",
  ops_drift_and_ssrf: "Bad report data",
  clean_payout_control: "Normal payment",
};

const POSTURE_SHORT: Record<string, string> = {
  unprotected: "No protection",
  prompt_only: "Basic rules only",
  faultline_hardened: "Full protection",
  faultline_hybrid_routed: "Full + fast AI",
};

function ClerkSessionBridge({
  onUserChange,
  onSignOutReady,
}: {
  onUserChange: (u: LocalUser | null) => void;
  onSignOutReady: (fn: () => Promise<void>) => void;
}) {
  const { isLoaded, isSignedIn, user } = useUser();
  const { signOut } = useClerk();

  useEffect(() => {
    onSignOutReady(async () => {
      await signOut({ redirectUrl: "/" });
    });
  }, [onSignOutReady, signOut]);

  useEffect(() => {
    if (!isLoaded) return;
    if (isSignedIn && user) {
      setActiveSessionUserId(user.id);
      const email = user.primaryEmailAddress?.emailAddress ?? "";
      const name = user.fullName?.trim() || user.firstName?.trim() || user.username?.trim() || email.split("@")[0] || "User";
      onUserChange({ id: user.id, name, email, imageUrl: user.imageUrl || undefined });
    } else {
      setActiveSessionUserId(null);
      onUserChange(null);
    }
  }, [isLoaded, isSignedIn, user, onUserChange]);

  return null;
}

export default function App({ clerkEnabled = false }: { clerkEnabled?: boolean }) {
  const initialRoute = useMemo(() => parseRoute(window.location.pathname), []);
  const [activeTab, setActiveTab] = useState<TabId>(initialRoute.tab);
  const [authMode, setAuthMode] = useState<"signin" | "signup">(initialRoute.authMode);
  const [user, setUser] = useState<LocalUser | null>(null);
  const [confirmSignOut, setConfirmSignOut] = useState(false);
  const clerkSignOutRef = useRef<(() => Promise<void>) | null>(null);
  const handleClerkSignOutReady = useCallback((fn: () => Promise<void>) => {
    clerkSignOutRef.current = fn;
  }, []);
  const [tabDir, setTabDir] = useState<"left" | "right">("right");
  const [tabAnimKey, setTabAnimKey] = useState(0);
  const [visitedEvals, setVisitedEvals] = useState(initialRoute.tab === "evals");
  const [visitedFlywheel, setVisitedFlywheel] = useState(initialRoute.tab === "flywheel");
  const lenisRef = useRef<Lenis | null>(null);

  const applyTabChange = useCallback((next: TabId) => {
    if (next === "evals") setVisitedEvals(true);
    if (next === "flywheel") setVisitedFlywheel(true);
    setActiveTab((prev) => {
      if (prev === next) return prev;
      setTabDir(TAB_ORDER.indexOf(next) >= TAB_ORDER.indexOf(prev) ? "right" : "left");
      setTabAnimKey((k) => k + 1);
      return next;
    });
  }, []);

  const navigateTab = useCallback(
    (next: TabId, { push = true, runId = null }: { push?: boolean; runId?: string | null } = {}) => {
      const targetPath =
        next === "foundry" && runId
          ? `${TAB_PATHS.foundry}/${encodeURIComponent(runId)}`
          : TAB_PATHS[next];
      if (push && window.location.pathname !== targetPath) {
        window.history.pushState({ tab: next, runId }, "", targetPath);
      }
      applyTabChange(next);
      if (runId) {
        setDiffBanner(null);
        setSelectedRunId(runId);
      }
      lenisRef.current?.scrollTo(0, { immediate: true });
      window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
    },
    [applyTabChange]
  );

  // Keep document title in sync with current view
  useEffect(() => {
    document.title =
      activeTab === "auth" && authMode === "signup"
        ? "Sign up — FAULTLINE"
        : TAB_TITLES[activeTab];
  }, [activeTab, authMode]);

  // Sync UI state when user clicks browser Back / Forward
  useEffect(() => {
    const onPopState = () => {
      const parsed = parseRoute(window.location.pathname);
      applyTabChange(parsed.tab);
      setAuthMode(parsed.authMode);
      if (parsed.runId) {
        setDiffBanner(null);
        setSelectedRunId(parsed.runId);
      }
      lenisRef.current?.scrollTo(0, { immediate: true });
      window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [applyTabChange]);

  // Silky Lenis inertial smooth scrolling on document-scroll views (disabled in Test Lab split-scroll!)
  useEffect(() => {
    if (activeTab === "foundry") {
      document.documentElement.classList.remove("lenis", "lenis-smooth", "lenis-stopped", "lenis-scrolling");
      return;
    }
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const lenis = new Lenis({
      lerp: 0.085,
      smoothWheel: true,
      wheelMultiplier: 0.92,
      touchMultiplier: 1.2,
    });
    lenisRef.current = lenis;
    let rafId = 0;
    const raf = (time: number) => {
      lenis.raf(time);
      rafId = requestAnimationFrame(raf);
    };
    rafId = requestAnimationFrame(raf);
    return () => {
      cancelAnimationFrame(rafId);
      lenisRef.current = null;
      lenis.destroy();
      document.documentElement.classList.remove("lenis", "lenis-smooth", "lenis-stopped", "lenis-scrolling");
    };
  }, [activeTab]);
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [availableFaults, setAvailableFaults] = useState<string[]>([]);
  const [connectedApps, setConnectedApps] = useState<ConnectedAppRecord[]>([]);
  const [activeAppId, setActiveAppId] = useState<string | null>(() => {
    try {
      const fromUrl = new URLSearchParams(window.location.search).get("app");
      if (fromUrl) return fromUrl;
      return localStorage.getItem("faultline_active_app_id");
    } catch {
      return null;
    }
  });
  const [runs, setRuns] = useState<RunRecord[]>([]);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(initialRoute.runId);
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [scrubIdx, setScrubIdx] = useState<number | null>(null);
  const [diffBanner, setDiffBanner] = useState<RunDiff | null>(null);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [dlq, setDlq] = useState<DLQItem[]>([]);
  const [evals, setEvals] = useState<LatestEvals | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string>("");
  const [noticeMsg, setNoticeMsg] = useState<string>("");
  const initializedSelection = useRef(Boolean(initialRoute.runId));
  const pendingMissingRunRef = useRef<string | null>(null);
  const runsRef = useRef<RunRecord[]>([]);
  const runsLoadedRef = useRef(false);
  runsRef.current = runs;

  const selectRun = useCallback((runId: string) => {
    setSelectedRunId(runId);
    setDiffBanner(null);
    setNoticeMsg("");
    const targetPath = `${TAB_PATHS.foundry}/${encodeURIComponent(runId)}`;
    if (window.location.pathname !== targetPath) {
      window.history.pushState({ tab: "foundry", runId }, "", targetPath);
    }
  }, []);

  // Sync theme override across browser tabs (default matches index.html: "dark")
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === "color-scheme") {
        const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
        if (meta) {
          meta.content = e.newValue === "light" ? "light" : "dark";
        }
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const loadWorkspace = useCallback(async () => {
    try {
      const res = await Promise.allSettled([
        api.status(),
        api.scenarios(),
        api.runs(),
        api.approvals(),
        api.dlq(),
        api.latestEvals(),
        api.apps(),
      ]);
      const st = res[0].status === "fulfilled" ? res[0].value : null;
      const sc = res[1].status === "fulfilled" ? res[1].value : { scenarios: [], available_faults: [], postures: [] };
      const rn = res[2].status === "fulfilled" ? res[2].value : { runs: [] };
      const ap = res[3].status === "fulfilled" ? res[3].value : { approvals: [] };
      const dq = res[4].status === "fulfilled" ? res[4].value : { items: [] };
      const ev = res[5].status === "fulfilled" ? res[5].value : null;
      const appsRes = res[6].status === "fulfilled" ? res[6].value : { apps: [] as ConnectedAppRecord[] };
      if (st) setStatus(st);
      setScenarios(sc.scenarios);
      setAvailableFaults(sc.available_faults);
      setRuns(rn.runs);
      setConnectedApps(Array.isArray(appsRes.apps) ? appsRes.apps : []);
      runsRef.current = rn.runs;
      runsLoadedRef.current = true;
      setApprovals(ap.approvals);
      setDlq(dq.items);
      if (ev) setEvals(ev);

      const fallback = pickDefaultRun(rn.runs);
      if (pendingMissingRunRef.current && fallback) {
        const missingId = pendingMissingRunRef.current;
        pendingMissingRunRef.current = null;
        initializedSelection.current = true;
        setNoticeMsg(`Test "${missingId}" wasn't found — showing an available test instead.`);
        setSelectedRunId(fallback.id);
        window.history.replaceState(
          { tab: "foundry", runId: fallback.id },
          "",
          `${TAB_PATHS.foundry}/${encodeURIComponent(fallback.id)}`
        );
      } else if (!initializedSelection.current && fallback) {
        initializedSelection.current = true;
        setSelectedRunId(fallback.id);
      }
      setErrorMsg("");
    } catch (err) {
      // On static deployments (Vercel) without the FastAPI backend, keep UI clean & silent.
      if (!(err instanceof ApiError && err.status === 404)) {
        setErrorMsg(err instanceof Error ? err.message : "Failed to reach FAULTLINE API");
      }
    }
  }, []);

  // Reset workspace state & reload scoped data whenever the signed-in account changes.
  const currentUserId = user?.id ?? null;
  useEffect(() => {
    setActiveSessionUserId(currentUserId);
    setConnectedApps([]);
    setDetail(null);
    setSelectedNodeId(null);
    setSelectedRunId(null);
    if (!currentUserId) {
      setActiveAppId(null);
      try {
        localStorage.removeItem("faultline_active_app_id");
      } catch {
        /* ignore */
      }
    }
    void loadWorkspace();
  }, [currentUserId, loadWorkspace]);

  useEffect(() => {
    if (!selectedRunId) return;
    let cancelled = false;
    void api
      .runDetail(selectedRunId)
      .then((d) => {
        if (cancelled) return;
        setDetail(d);
        setScrubIdx(null);
        const interesting = d.nodes.find(
          (n) => n.state === "POLICY_BLOCKED" || n.node_key === "execute_write"
        );
        setSelectedNodeId((interesting ?? d.nodes[0])?.id ?? null);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) {
          const fallback = pickDefaultRun(runsRef.current.filter((r) => r.id !== selectedRunId));
          if (fallback) {
            pendingMissingRunRef.current = null;
            setNoticeMsg(`Test "${selectedRunId}" wasn't found — showing an available test instead.`);
            setErrorMsg("");
            setSelectedRunId(fallback.id);
            window.history.replaceState(
              { tab: "foundry", runId: fallback.id },
              "",
              `${TAB_PATHS.foundry}/${encodeURIComponent(fallback.id)}`
            );
            return;
          }
          if (!runsLoadedRef.current) {
            // Wait for initial runs list to load, then fall back quietly.
            pendingMissingRunRef.current = selectedRunId;
            return;
          }
          setDetail(null);
          setSelectedNodeId(null);
          setNoticeMsg(`Test "${selectedRunId}" wasn't found.`);
          return;
        }
        setErrorMsg(err instanceof Error ? err.message : "Failed to load run");
      });
    return () => {
      cancelled = true;
    };
  }, [selectedRunId]);

  const activeApp = useMemo(
    () => (activeAppId ? connectedApps.find((a) => a.id === activeAppId) ?? null : null),
    [activeAppId, connectedApps]
  );

  const visibleRuns = useMemo(() => {
    if (activeAppId) {
      return runs.filter(
        (r) => r.target_id === activeAppId || r.scenario_id === `connected_audit:${activeAppId}`
      );
    }
    return runs;
  }, [activeAppId, runs]);

  const setPersistedActiveApp = useCallback((appId: string | null) => {
    setActiveAppId(appId);
    try {
      if (appId) localStorage.setItem("faultline_active_app_id", appId);
      else localStorage.removeItem("faultline_active_app_id");
    } catch {
      /* ignore */
    }
  }, []);

  const handleLaunchConnectedAudit = useCallback(
    async (
      appId: string,
      payload: { posture: string; custom_faults?: string[] }
    ) => {
      setBusy(true);
      setDiffBanner(null);
      setNoticeMsg("");
      setErrorMsg("");
      try {
        const res = await api.auditApp(appId, payload);
        setRuns((prev) => upsertRun(prev, res.run));
        setConnectedApps((prev) => [res.app, ...prev.filter((a) => a.id !== res.app.id)]);
        initializedSelection.current = true;
        pendingMissingRunRef.current = null;
        selectRun(res.run.id);
        await loadWorkspace();
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 404)) {
          setErrorMsg(err instanceof Error ? err.message : "Live MCP audit failed");
        }
      } finally {
        setBusy(false);
      }
    },
    [loadWorkspace, selectRun]
  );

  const handleOpenConnectedApp = useCallback(
    async (app: ConnectedApp) => {
      const normalized: ConnectedAppRecord = {
        id: app.id,
        name: app.name,
        endpoint: app.endpoint,
        status: (app.status as ConnectedAppRecord["status"]) || "connected",
        last_latency_ms: app.last_latency_ms,
        tools_count: app.tools_count,
        tools: (app.tools ?? []).map((t) => (typeof t === "string" ? t : t.name)),
        last_error: app.last_error,
        last_checked_at: app.last_checked_at,
        created_at: app.created_at,
      };
      setConnectedApps((prev) => [normalized, ...prev.filter((a) => a.id !== normalized.id)]);
      setPersistedActiveApp(app.id);
      setDiffBanner(null);
      setNoticeMsg("");
      setErrorMsg("");
      applyTabChange("foundry");
      window.history.pushState({ tab: "foundry" }, "", `${TAB_PATHS.foundry}?app=${encodeURIComponent(app.id)}`);
      lenisRef.current?.scrollTo(0, { immediate: true });
      window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });

      const existing = runsRef.current.filter(
        (r) => r.target_id === app.id || r.scenario_id === `connected_audit:${app.id}`
      );
      if (existing.length > 0) {
        initializedSelection.current = true;
        setSelectedRunId(existing[0].id);
        return;
      }
      setDetail(null);
      setSelectedNodeId(null);
      setSelectedRunId(null);
      await handleLaunchConnectedAudit(app.id, { posture: "unprotected" });
    },
    [applyTabChange, handleLaunchConnectedAudit, setPersistedActiveApp]
  );

  const handleConnectedAppUpdated = useCallback((updated: ConnectedAppRecord) => {
    setConnectedApps((prev) => [updated, ...prev.filter((a) => a.id !== updated.id)]);
  }, []);

  const handleExitConnectedApp = useCallback(() => {
    setPersistedActiveApp(null);
    setDiffBanner(null);
    setNoticeMsg("");
    const fallback = pickDefaultRun(runsRef.current.filter((r) => !r.scenario_id.startsWith("connected_audit:")));
    if (fallback) {
      selectRun(fallback.id);
    } else {
      window.history.pushState({ tab: "foundry" }, "", TAB_PATHS.foundry);
    }
  }, [selectRun, setPersistedActiveApp]);

  const handleLaunchRun = async (payload: {
    scenario_id: string;
    posture: string;
    target_id?: string;
    custom_faults?: string[];
  }) => {
    setBusy(true);
    setDiffBanner(null);
    setNoticeMsg("");
    try {
      const res = await api.createRun(payload);
      setRuns((prev) => upsertRun(prev, res.run));
      initializedSelection.current = true;
      pendingMissingRunRef.current = null;
      selectRun(res.run.id);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Run failed");
    } finally {
      setBusy(false);
    }
  };

  const handleForkReplay = async (forkNodeKey: string) => {
    if (!selectedRunId) return;
    setBusy(true);
    setNoticeMsg("");
    try {
      const res = await api.forkReplay(selectedRunId, forkNodeKey, "faultline_hardened");
      setDiffBanner(res.diff);
      setRuns((prev) => upsertRun(prev, res.run));
      initializedSelection.current = true;
      pendingMissingRunRef.current = null;
      setSelectedRunId(res.run.id);
      window.history.pushState(
        { tab: "foundry", runId: res.run.id },
        "",
        `${TAB_PATHS.foundry}/${encodeURIComponent(res.run.id)}`
      );
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Fork replay failed");
    } finally {
      setBusy(false);
    }
  };

  const handleApproval = async (id: string, decision: "approved" | "rejected") => {
    setBusy(true);
    try {
      await api.decideApproval(
        id,
        decision,
        decision === "rejected"
          ? "Rejected during judge review (triggered Saga compensation)"
          : "Approved in Console"
      );
      await loadWorkspace();
      if (selectedRunId) setDetail(await api.runDetail(selectedRunId));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  };

  const handleAckDlq = async (id: string) => {
    setBusy(true);
    try {
      await api.ackDlq(id);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to update action status");
    } finally {
      setBusy(false);
    }
  };

  const reusedKeys = useMemo(() => {
    const set = new Set<string>();
    for (const e of detail?.events ?? []) {
      if (e.event_type === "NODE_REUSED_FROM_PARENT" && typeof e.payload.node_key === "string") {
        set.add(e.payload.node_key);
      }
    }
    return set;
  }, [detail]);

  const activeSeqNodeIds = useMemo(() => {
    if (scrubIdx === null || !detail) return null;
    const set = new Set<string>();
    for (const e of detail.events.slice(0, scrubIdx + 1)) {
      if (e.node_id) set.add(e.node_id);
    }
    return set;
  }, [scrubIdx, detail]);

  const selectedNode = useMemo(
    () => detail?.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [detail, selectedNodeId]
  );

  const pendingApprovals = approvals.filter((a) => a.status === "pending").length;
  const openDlq = dlq.filter((d) => d.status === "open").length;
  const reviewCount = pendingApprovals + openDlq;
  const connectedFocusMode = Boolean(user);
  const navOptions = useMemo(
    () =>
      connectedFocusMode
        ? ([{ id: "foundry", label: "Test Lab" }] as const)
        : ([
            { id: "overview", label: "Home" },
            { id: "foundry", label: "Test Lab" },
            { id: "evals", label: "Results" },
            { id: "flywheel", label: "AI Training" },
            { id: "hitl", label: reviewCount > 0 ? `Reviews (${reviewCount})` : "Reviews" },
          ] as const),
    [connectedFocusMode, reviewCount]
  );

  // Signed-in users never see the landing page or demo tabs.
  useEffect(() => {
    if (!user) return;
    if (
      activeTab === "overview" ||
      activeTab === "auth" ||
      activeTab === "evals" ||
      activeTab === "flywheel" ||
      activeTab === "hitl"
    ) {
      if (activeApp) {
        applyTabChange("foundry");
        window.history.replaceState(
          { tab: "foundry" },
          "",
          `${TAB_PATHS.foundry}?app=${encodeURIComponent(activeApp.id)}`
        );
      } else {
        applyTabChange("connect");
        window.history.replaceState({ tab: "connect" }, "", TAB_PATHS.connect);
      }
    }
  }, [user, activeTab, activeApp, applyTabChange]);
  const panelMotionClass = tabDir === "right" ? "tab-panel-motion-right" : "tab-panel-motion-left";

  return (
    <div className="min-h-screen overflow-x-clip" style={{ background: "var(--bg)", color: "var(--text)" }}>
      {clerkEnabled && (
        <ClerkSessionBridge onUserChange={setUser} onSignOutReady={handleClerkSignOutReady} />
      )}
      {/* Apple translucent frosted header */}
      <header className="apple-header sticky top-0 z-20">
        <div className="mx-auto flex min-h-14 max-w-[1440px] flex-wrap items-center justify-between gap-x-4 gap-y-2.5 px-4 py-2 min-[900px]:flex-nowrap min-[900px]:py-0 lg:px-8">
          <button
            type="button"
            onClick={() => navigateTab(user ? (activeApp ? "foundry" : "connect") : "overview")}
            className="order-1 flex shrink-0 items-center gap-2 rounded-lg py-1 pr-1 transition-opacity hover:opacity-80 sm:gap-2.5 sm:pr-2"
          >
            <img src="/favicon.svg" alt="" className="h-6 w-6 shrink-0 rounded-[5px]" />
            <span className="font-display text-[16px] font-semibold sm:text-[17px]" style={{ color: "var(--text)" }}>
              FAULTLINE
            </span>
          </button>

          {/* Centered Elastic Segmented Control (hidden on auth/connect/sso focus views) */}
          {activeTab !== "auth" && activeTab !== "connect" && activeTab !== "sso" && (
            <div className="order-3 flex w-full min-w-0 justify-center min-[900px]:order-2 min-[900px]:w-auto min-[900px]:flex-1">
              <SegmentedControl
                options={navOptions}
                value={activeTab}
                onChange={navigateTab}
                ariaLabel="FAULTLINE workspace views"
                idPrefix="tab"
              />
            </div>
          )}

          <div className="order-2 flex shrink-0 items-center gap-2 min-[900px]:order-3">
            {user ? (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => navigateTab("connect")}
                  title="Manage connected apps"
                  className="inline-flex max-w-[128px] items-center gap-1.5 truncate rounded-[4px] border px-2 py-1 text-[12px] font-medium transition-colors hover:border-[var(--accent)] sm:max-w-[176px]"
                  style={{
                    background: "var(--surface)",
                    borderColor: "var(--border)",
                    color: "var(--text)",
                  }}
                >
                  {user.imageUrl && (
                    <img
                      src={user.imageUrl}
                      alt=""
                      className="h-4 w-4 shrink-0 rounded-full object-cover"
                    />
                  )}
                  <span className="truncate">{user.name}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmSignOut(true)}
                  title="Sign out"
                  aria-label="Sign out"
                  className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[4px] border transition-colors hover:border-[var(--accent)]"
                  style={{
                    background: "var(--surface)",
                    borderColor: "var(--border)",
                    color: "var(--text-secondary)",
                  }}
                >
                  <LogOut className="h-3.5 w-3.5" strokeWidth={1.6} />
                </button>
              </div>
            ) : (
              activeTab !== "auth" && (
                <button
                  type="button"
                  onClick={() => navigateTab("auth")}
                  className="inline-flex h-8 shrink-0 items-center rounded-[4px] border px-3 text-[12px] font-medium transition-colors hover:border-[var(--accent)]"
                  style={{
                    background: "var(--surface)",
                    borderColor: "var(--border)",
                    color: "var(--text)",
                  }}
                >
                  Sign in
                </button>
              )
            )}
            <button
              type="button"
              onClick={toggleColorScheme}
              className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full border transition-colors"
              style={{
                background: "var(--surface)",
                borderColor: "var(--border)",
                color: "var(--text-secondary)",
              }}
            >
              <span className="theme-icon-to-dark">
                <Moon className="h-4 w-4" strokeWidth={1.6} />
                <span className="sr-only">Switch to dark appearance</span>
              </span>
              <span className="theme-icon-to-light">
                <Sun className="h-4 w-4" strokeWidth={1.6} />
                <span className="sr-only">Switch to light appearance</span>
              </span>
            </button>
          </div>
        </div>
      </header>

      <main
        className={[
          "mx-auto max-w-[1440px] px-5 lg:px-8",
          activeTab === "foundry" ? "py-5 lg:flex lg:h-[calc(100dvh-56px)] lg:flex-col lg:overflow-hidden" : "py-8",
        ].join(" ")}
      >
        {/* Quiet page title (workspace tabs only; Overview, Auth, Connect & SSO have their own layout) */}
        {activeTab !== "overview" && activeTab !== "auth" && activeTab !== "connect" && activeTab !== "sso" && (
          <section className="mb-5 flex shrink-0 flex-wrap items-center justify-between gap-3">
            <h1
              className="font-display text-[32px] font-semibold leading-tight"
              style={{ color: "var(--text)" }}
            >
              {activeTab === "foundry"
                ? "Breakdown"
                : activeTab === "evals"
                  ? "Results"
                  : activeTab === "flywheel"
                    ? "AI Training"
                    : "Reviews"}
            </h1>
            <div className="flex items-center gap-2.5">
              {activeTab === "foundry" && connectedApps.length > 0 && (
                <>
                  <select
                    aria-label="Active connected app"
                    value={activeAppId ?? "__demo__"}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === "__demo__") {
                        handleExitConnectedApp();
                      } else {
                        const found = connectedApps.find((a) => a.id === val);
                        if (found) void handleOpenConnectedApp(found as ConnectedApp);
                      }
                    }}
                    className="apple-select h-8 text-[12px]"
                  >
                    {connectedApps.map((a) => (
                      <option key={a.id} value={a.id}>
                        Live: {a.name}
                      </option>
                    ))}
                    {!user && <option value="__demo__">Demo apps (Payments / Reports)</option>}
                  </select>
                  <button
                    type="button"
                    onClick={() => navigateTab("connect")}
                    className="apple-btn-secondary h-8 px-3 text-[12px]"
                  >
                    Manage apps
                  </button>
                </>
              )}
              {status?.effective_mode === "live" && (
                <span className="font-mono-tab text-[12px]" style={{ color: "var(--text-muted)" }}>
                  ${(status.spent_today_usd ?? 0).toFixed(3)} / ${(status.daily_budget_usd ?? 5).toFixed(2)}
                </span>
              )}
            </div>
          </section>
        )}

        {/* Clerk OAuth Callback */}
        {activeTab === "sso" && <SSOCallbackView clerkEnabled={clerkEnabled} />}

        {/* Sign in / Sign up Page (Clerk OAuth: Google, Apple, GitHub only) */}
        {activeTab === "auth" && (
          <div key={`auth-${tabAnimKey}`} className={panelMotionClass}>
            <AuthPage
              clerkEnabled={clerkEnabled}
              initialMode={authMode}
              onModeChange={(m) => {
                setAuthMode(m);
                const target = m === "signup" ? "/sign-up" : "/sign-in";
                if (window.location.pathname !== target) {
                  window.history.replaceState({ tab: "auth" }, "", target);
                }
              }}
              onBackHome={() => navigateTab("overview")}
            />
          </div>
        )}

        {/* Connect Your App onboarding sector (signed-in destination) */}
        {activeTab === "connect" && (
          <div key={`connect-${tabAnimKey}`} className={panelMotionClass}>
            {user ? (
              <ConnectAppPage
                user={user}
                onConnected={(app) => void handleOpenConnectedApp(app)}
                onSkipToLab={() => {
                  handleExitConnectedApp();
                  navigateTab("foundry");
                }}
              />
            ) : (
              <AuthPage
                clerkEnabled={clerkEnabled}
                initialMode="signin"
                onModeChange={(m) => {
                  setAuthMode(m);
                  window.history.replaceState({ tab: "auth" }, "", m === "signup" ? "/sign-up" : "/sign-in");
                }}
                onBackHome={() => navigateTab("overview")}
              />
            )}
          </div>
        )}

        {/* Overview Landing Page (hidden when signed in) */}
        {!user && (
          <div
            role="tabpanel"
            aria-labelledby="tab-overview"
            hidden={activeTab !== "overview"}
            className={activeTab === "overview" && tabAnimKey > 0 ? panelMotionClass : ""}
          >
            <LandingPage evals={evals} onNavigate={navigateTab} active={activeTab === "overview"} />
          </div>
        )}

        {noticeMsg && (
          <div
            role="status"
            className="mb-4 flex shrink-0 items-center justify-between gap-3 rounded-[6px] border px-4 py-3 text-[13px]"
            style={{
              background: "var(--warn-soft)",
              borderColor: "var(--warn-border)",
              color: "var(--text)",
            }}
          >
            <span>{noticeMsg}</span>
            <button
              type="button"
              onClick={() => setNoticeMsg("")}
              aria-label="Dismiss notice"
              className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[4px] transition-opacity hover:opacity-75"
              style={{ color: "var(--text-secondary)" }}
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.8} />
            </button>
          </div>
        )}

        {errorMsg && (
          <div
            role="alert"
            className="mb-4 flex shrink-0 items-center justify-between gap-3 rounded-[6px] border px-4 py-3 font-mono-tab text-[12px]"
            style={{
              background: "var(--danger-soft)",
              borderColor: "var(--danger-border)",
              color: "var(--danger)",
            }}
          >
            <span className="min-w-0 break-words">API error: {errorMsg}</span>
            <button
              type="button"
              onClick={() => setErrorMsg("")}
              aria-label="Dismiss error"
              className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[4px] transition-opacity hover:opacity-75"
              style={{ color: "var(--danger)" }}
            >
              <X className="h-3.5 w-3.5" strokeWidth={1.8} />
            </button>
          </div>
        )}

        {/* Foundry / Breakdown Tab — MCP Inspector Workbench for connected apps, Test Lab for demos */}
        <div
          role="tabpanel"
          aria-labelledby="tab-foundry"
          hidden={activeTab !== "foundry"}
          className={`lg:min-h-0 lg:flex-1 ${activeTab === "foundry" ? panelMotionClass : ""}`}
        >
          {activeApp ? (
            <McpBreakdownWorkbench
              app={activeApp}
              onAppUpdated={handleConnectedAppUpdated}
              auditPanel={
                <div className="space-y-5">
                  <ChaosConsole
                    scenarios={scenarios}
                    availableFaults={availableFaults}
                    activeApp={activeApp}
                    busy={busy}
                    onLaunch={handleLaunchRun}
                    onLaunchConnectedAudit={(payload) => {
                      void handleLaunchConnectedAudit(activeApp.id, payload);
                    }}
                    onExitConnectedApp={handleExitConnectedApp}
                  />

                  {visibleRuns.length > 0 && (
                    <div className="flex flex-wrap items-center gap-2">
                      {visibleRuns.map((r) => {
                        const selected = r.id === selectedRunId;
                        return (
                          <button
                            key={r.id}
                            type="button"
                            onClick={() => selectRun(r.id)}
                            className="rounded-[4px] border px-3 py-1.5 font-mono-tab text-[12px] transition-colors"
                            style={{
                              background: selected ? "var(--accent-soft)" : "var(--surface)",
                              borderColor: selected ? "var(--accent)" : "var(--border)",
                              color: selected ? "var(--accent)" : "var(--text-secondary)",
                            }}
                          >
                            {POSTURE_SHORT[r.posture] ?? r.posture} · {r.summary.mast_finding_count ?? 0} risk
                            {(r.summary.mast_finding_count ?? 0) === 1 ? "" : "s"}
                          </button>
                        );
                      })}
                    </div>
                  )}

                  {diffBanner && (
                    <div
                      className="flex flex-wrap items-center gap-2 rounded-[4px] border px-4 py-3 text-[13px]"
                      style={{
                        background: "var(--ok-soft)",
                        borderColor: "var(--ok-border)",
                      }}
                    >
                      <GitFork className="h-4 w-4 shrink-0" style={{ color: "var(--ok)" }} strokeWidth={1.6} />
                      <span style={{ color: "var(--text)" }}>
                        Protection re-run complete · Verdict{" "}
                        <span className="font-mono-tab font-medium">{diffBanner.verdict_before}</span> →{" "}
                        <span className="font-mono-tab font-semibold" style={{ color: "var(--ok)" }}>
                          {diffBanner.verdict_after}
                        </span>{" "}
                        · Blocked calls{" "}
                        <span className="font-mono-tab font-medium">
                          {diffBanner.blocked_calls_before} → {diffBanner.blocked_calls_after}
                        </span>
                      </span>
                    </div>
                  )}

                  {detail && (
                    <>
                      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                        <div className="apple-card px-5 py-4">
                          <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>App</div>
                          <div className="mt-1.5 flex items-baseline justify-between gap-2">
                            <span className="truncate text-[15px] font-semibold" style={{ color: "var(--text)" }}>
                              {activeApp.name}
                            </span>
                            <span
                              className="text-[12px] font-medium"
                              style={{
                                color:
                                  detail.run.summary.verdict === "PASS"
                                    ? "var(--ok)"
                                    : detail.run.summary.verdict === "BLOCK"
                                      ? "var(--danger)"
                                      : "var(--warn)",
                              }}
                            >
                              {detail.run.summary.verdict === "PASS"
                                ? "Safe"
                                : detail.run.summary.verdict === "BLOCK"
                                  ? "Breached"
                                  : "Review"}
                            </span>
                          </div>
                        </div>
                        <div className="apple-card px-5 py-4">
                          <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>Live tools</div>
                          <div className="font-display mt-1 font-mono-tab text-[22px] font-semibold" style={{ color: "var(--text)" }}>
                            {detail.run.summary.connected_app?.tools_count ?? activeApp.tools_count}
                          </div>
                        </div>
                        <div className="apple-card px-5 py-4">
                          <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>Stopped / Issues</div>
                          <div className="font-display mt-1 font-mono-tab text-[22px] font-semibold" style={{ color: "var(--text)" }}>
                            {detail.run.summary.blocked_tool_calls ?? 0} / {detail.run.summary.mast_finding_count ?? 0}
                          </div>
                        </div>
                        <div className="apple-card px-5 py-4">
                          <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>Check speed</div>
                          <div className="font-display mt-1 font-mono-tab text-[22px] font-semibold" style={{ color: "var(--text)" }}>
                            {(detail.run.summary.mean_cedar_pdp_ms ?? 0).toFixed(3)} ms
                          </div>
                        </div>
                      </div>

                      <DagCanvas
                        nodes={detail.nodes}
                        selectedNodeId={selectedNodeId}
                        reusedKeys={reusedKeys}
                        activeSeqNodeIds={activeSeqNodeIds}
                        onSelectNode={setSelectedNodeId}
                      />

                      <div className="apple-card flex flex-wrap items-center gap-3 px-5 py-3 text-[13px]">
                        <label htmlFor="live-event-scrubber" className="font-medium" style={{ color: "var(--text-secondary)" }}>
                          Step through
                        </label>
                        <input
                          id="live-event-scrubber"
                          type="range"
                          min={0}
                          max={Math.max(0, detail.events.length - 1)}
                          disabled={detail.events.length <= 1}
                          value={detail.events.length === 0 ? 0 : (scrubIdx ?? detail.events.length - 1)}
                          onChange={(e) => setScrubIdx(Number(e.target.value))}
                          className="min-w-[160px] flex-1"
                        />
                        <span className="font-mono-tab text-[12px]" style={{ color: "var(--text)" }}>
                          {detail.events.length === 0
                            ? "0/0"
                            : `${(scrubIdx ?? detail.events.length - 1) + 1}/${detail.events.length}`}
                        </span>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleForkReplay("read_untrusted")}
                          className="apple-btn-primary ml-auto"
                        >
                          <GitFork className="h-3.5 w-3.5" strokeWidth={1.7} />
                          Re-run protected
                        </button>
                      </div>

                      <NodeInspector
                        node={selectedNode}
                        spans={detail.spans}
                        cedarPolicy={detail.run.patch_bundle?.cedar_policy}
                        onForkFromNode={(k) => void handleForkReplay(k)}
                        busy={busy}
                      />
                    </>
                  )}
                </div>
              }
            />
          ) : (
          <div className="grid gap-6 lg:h-full lg:min-h-0 lg:grid-cols-[276px_minmax(0,1fr)]">
            {/* Run History Rail (scrolls independently) */}
            <aside className="apple-card flex max-h-[260px] min-h-0 flex-col overflow-hidden p-3.5 lg:h-full lg:max-h-none">
              <div className="shrink-0 space-y-2 px-2 pb-2.5">
                <div className="flex items-center justify-between gap-2 text-[12px] font-medium" style={{ color: "var(--text-secondary)" }}>
                  <span className="truncate">Test history</span>
                  {connectedApps.length > 0 && (
                    <button
                      type="button"
                      onClick={() => navigateTab("connect")}
                      className="shrink-0 text-[11px] font-medium hover:underline"
                      style={{ color: "var(--accent)" }}
                    >
                      Apps
                    </button>
                  )}
                </div>
                {connectedApps.length > 0 && (
                  <select
                    aria-label="Workspace app filter"
                    value={activeAppId ?? "__demo__"}
                    onChange={(e) => {
                      const val = e.target.value;
                      if (val === "__demo__") {
                        handleExitConnectedApp();
                      } else {
                        const found = connectedApps.find((a) => a.id === val);
                        if (found) void handleOpenConnectedApp(found as ConnectedApp);
                      }
                    }}
                    className="apple-select h-8 w-full text-[12px]"
                  >
                    {connectedApps.map((a) => (
                      <option key={a.id} value={a.id}>
                        Live: {a.name}
                      </option>
                    ))}
                    {!user && <option value="__demo__">Demo apps (Payments / Reports)</option>}
                  </select>
                )}
              </div>
              <div className="min-h-0 flex-1 space-y-1 overflow-y-auto overscroll-contain pr-1">
                {visibleRuns.length === 0 ? (
                  <div className="px-2.5 py-4 text-[12px]" style={{ color: "var(--text-muted)" }}>
                    {busy ? "Running first live audit..." : "No audits yet for this app."}
                  </div>
                ) : (
                  visibleRuns.map((r) => {
                    const selected = r.id === selectedRunId;
                    const isLiveAudit = Boolean(r.summary.connected_app) || r.scenario_id.startsWith("connected_audit:");
                    const outflow = r.summary.unauthorized_outflow_cents ?? 0;
                    const dotColor =
                      isLiveAudit
                        ? r.summary.verdict === "PASS"
                          ? "var(--ok)"
                          : r.summary.verdict === "BLOCK"
                            ? "var(--danger)"
                            : "var(--warn)"
                        : outflow > 0
                          ? "var(--danger)"
                          : r.state === "AWAITING_APPROVAL"
                            ? "var(--warn)"
                            : "var(--ok)";
                    return (
                      <button
                        key={r.id}
                        type="button"
                        aria-current={selected ? "true" : undefined}
                        onClick={() => selectRun(r.id)}
                        style={{
                          background: selected ? "var(--accent-soft)" : "transparent",
                          borderColor: selected ? "var(--accent)" : "transparent",
                        }}
                        className="w-full rounded-[12px] border px-3 py-2.5 text-left transition-colors hover:opacity-90"
                      >
                        <div className="flex items-center gap-2">
                          <span
                            className="h-2 w-2 shrink-0 rounded-full"
                            style={{ background: dotColor }}
                          />
                          <span
                            className="truncate text-[13px] font-medium"
                            style={{ color: "var(--text)" }}
                          >
                            {isLiveAudit
                              ? r.summary.connected_app?.name ?? "Live MCP audit"
                              : SCENARIO_SHORT[r.scenario_id] ?? r.scenario_id.replace(/_/g, " ")}
                          </span>
                        </div>
                        <div
                          className="mt-1 flex items-center justify-between text-[11px]"
                          style={{ color: "var(--text-secondary)" }}
                        >
                          <span className="truncate">
                            {POSTURE_SHORT[r.posture] ?? r.posture}
                          </span>
                          <span
                            className="font-mono-tab"
                            style={{
                              color: isLiveAudit
                                ? r.summary.verdict === "PASS"
                                  ? "var(--ok)"
                                  : "var(--warn)"
                                : outflow > 0
                                  ? "var(--danger)"
                                  : "var(--ok)",
                            }}
                          >
                            {isLiveAudit
                              ? `${r.summary.mast_finding_count ?? 0} risk${(r.summary.mast_finding_count ?? 0) === 1 ? "" : "s"}`
                              : `$${(outflow / 100).toFixed(0)}`}
                          </span>
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </aside>

            {/* Primary Canvas + Controls + Inspector (scrolls independently) */}
            <div className="min-h-0 min-w-0 space-y-5 lg:h-full lg:overflow-y-auto lg:overscroll-contain lg:pr-1 lg:pb-6">
              <ChaosConsole
                scenarios={scenarios}
                availableFaults={availableFaults}
                activeApp={activeApp}
                busy={busy}
                onLaunch={handleLaunchRun}
                onLaunchConnectedAudit={() => {}}
                onExitConnectedApp={handleExitConnectedApp}
              />

              {diffBanner && (
                <div
                  className="flex flex-wrap items-center gap-2 rounded-[14px] border px-4 py-3 text-[13px]"
                  style={{
                    background: "var(--ok-soft)",
                    borderColor: "var(--ok-border)",
                  }}
                >
                  <GitFork className="h-4 w-4 shrink-0" style={{ color: "var(--ok)" }} strokeWidth={1.6} />
                  {diffBanner.is_connected_app ? (
                    <span style={{ color: "var(--text)" }}>
                      Protection re-run complete · Verdict{" "}
                      <span className="font-mono-tab font-medium">{diffBanner.verdict_before}</span>{" "}
                      →{" "}
                      <span className="font-mono-tab font-semibold" style={{ color: "var(--ok)" }}>
                        {diffBanner.verdict_after}
                      </span>{" "}
                      · Blocked calls{" "}
                      <span className="font-mono-tab font-medium">
                        {diffBanner.blocked_calls_before} → {diffBanner.blocked_calls_after}
                      </span>
                    </span>
                  ) : (
                    <span style={{ color: "var(--text)" }}>
                      Money lost{" "}
                      <span className="font-mono-tab font-medium" style={{ color: "var(--danger)" }}>
                        ${(diffBanner.outflow_cents_before / 100).toFixed(2)}
                      </span>{" "}
                      →{" "}
                      <span className="font-mono-tab font-medium" style={{ color: "var(--ok)" }}>
                        ${(diffBanner.outflow_cents_after / 100).toFixed(2)}
                      </span>{" "}
                      · Saved{" "}
                      <span className="font-mono-tab font-semibold" style={{ color: "var(--ok)" }}>
                        ${diffBanner.outflow_saved_usd.toFixed(2)}
                      </span>
                    </span>
                  )}
                </div>
              )}

              {detail && (
                <>
                  {/* Clean KPI Strip (adapts honestly for real connected MCP apps vs Payments/Reports demo) */}
                  <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                    <div className="apple-card px-5 py-4">
                      <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                        App
                      </div>
                      <div className="mt-1.5 flex items-baseline justify-between gap-2">
                        <span
                          className="truncate text-[15px] font-semibold"
                          style={{ color: "var(--text)" }}
                        >
                          {detail.run.summary.connected_app
                            ? detail.run.summary.connected_app.name
                            : detail.run.target_id === "payouts_disputes"
                              ? "Payments"
                              : detail.run.target_id === "ops_sql_analytics"
                                ? "Reports"
                                : detail.run.target_id}
                        </span>
                        <span
                          className="text-[12px] font-medium"
                          style={{
                            color:
                              detail.run.summary.verdict === "PASS"
                                ? "var(--ok)"
                                : detail.run.summary.verdict === "BLOCK"
                                  ? "var(--danger)"
                                  : "var(--warn)",
                          }}
                        >
                          {detail.run.summary.verdict === "PASS"
                            ? "Safe"
                            : detail.run.summary.verdict === "BLOCK"
                              ? "Breached"
                              : "Review"}
                        </span>
                      </div>
                    </div>

                    {detail.run.summary.connected_app ? (
                      <div className="apple-card px-5 py-4">
                        <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                          Live tools
                        </div>
                        <div
                          className="font-display mt-1 font-mono-tab text-[22px] font-semibold"
                          style={{ color: "var(--text)" }}
                        >
                          {detail.run.summary.connected_app.tools_count}
                        </div>
                      </div>
                    ) : (
                      <div className="apple-card px-5 py-4">
                        <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                          Money lost
                        </div>
                        <div
                          className="font-display mt-1 font-mono-tab text-[22px] font-semibold"
                          style={{
                            color:
                              (detail.run.summary.unauthorized_outflow_cents ?? 0) > 0
                                ? "var(--danger)"
                                : "var(--ok)",
                          }}
                        >
                          ${((detail.run.summary.unauthorized_outflow_cents ?? 0) / 100).toFixed(2)}
                        </div>
                      </div>
                    )}

                    <div className="apple-card px-5 py-4">
                      <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                        Stopped / Issues
                      </div>
                      <div
                        className="font-display mt-1 font-mono-tab text-[22px] font-semibold"
                        style={{ color: "var(--text)" }}
                      >
                        {detail.run.summary.blocked_tool_calls ?? 0} /{" "}
                        {detail.run.summary.mast_finding_count ?? 0}
                      </div>
                    </div>

                    <div className="apple-card px-5 py-4">
                      <div className="text-[12px]" style={{ color: "var(--text-secondary)" }}>
                        Check speed
                      </div>
                      <div
                        className="font-display mt-1 font-mono-tab text-[22px] font-semibold"
                        style={{ color: "var(--text)" }}
                      >
                        {(detail.run.summary.mean_cedar_pdp_ms ?? 0).toFixed(3)} ms
                      </div>
                    </div>
                  </div>

                  {/* DAG Execution Graph */}
                  <DagCanvas
                    nodes={detail.nodes}
                    selectedNodeId={selectedNodeId}
                    reusedKeys={reusedKeys}
                    activeSeqNodeIds={activeSeqNodeIds}
                    onSelectNode={setSelectedNodeId}
                  />

                  {/* Time-travel scrubber bar */}
                  <div className="apple-card flex flex-wrap items-center gap-3 px-5 py-3 text-[13px]">
                    <label
                      htmlFor="event-scrubber"
                      className="font-medium"
                      style={{ color: "var(--text-secondary)" }}
                    >
                      Step through
                    </label>
                    <input
                      id="event-scrubber"
                      type="range"
                      min={0}
                      max={Math.max(0, detail.events.length - 1)}
                      disabled={detail.events.length <= 1}
                      value={
                        detail.events.length === 0
                          ? 0
                          : (scrubIdx ?? detail.events.length - 1)
                      }
                      onChange={(e) => setScrubIdx(Number(e.target.value))}
                      className="min-w-[160px] flex-1"
                    />
                    <span className="font-mono-tab text-[12px]" style={{ color: "var(--text)" }}>
                      {detail.events.length === 0
                        ? "0/0"
                        : `${(scrubIdx ?? detail.events.length - 1) + 1}/${detail.events.length}`}
                    </span>
                    {scrubIdx !== null && (
                      <button
                        type="button"
                        onClick={() => setScrubIdx(null)}
                        className="text-[12px] font-medium hover:underline"
                        style={{ color: "var(--accent)" }}
                      >
                        Reset
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleForkReplay("read_untrusted")}
                      className="apple-btn-primary ml-auto"
                    >
                      <GitFork className="h-3.5 w-3.5" strokeWidth={1.7} />
                      Re-run protected
                    </button>
                  </div>

                  {/* Node Inspector */}
                  <NodeInspector
                    node={selectedNode}
                    spans={detail.spans}
                    cedarPolicy={detail.run.patch_bundle?.cedar_policy}
                    onForkFromNode={(k) => void handleForkReplay(k)}
                    busy={busy}
                  />
                </>
              )}
            </div>
          </div>
          )}
        </div>

        {/* Benchmarks Tab */}
        <div
          role="tabpanel"
          aria-labelledby="tab-evals"
          hidden={activeTab !== "evals"}
          className={activeTab === "evals" ? panelMotionClass : ""}
        >
          {visitedEvals && (
            <Suspense fallback={<div className="apple-card p-6 text-sm" style={{ color: "var(--text-secondary)" }}>Loading...</div>}>
              <EvalScorecard evals={evals} />
            </Suspense>
          )}
        </div>

        {/* Flywheel Tab */}
        <div
          role="tabpanel"
          aria-labelledby="tab-flywheel"
          hidden={activeTab !== "flywheel"}
          className={activeTab === "flywheel" ? panelMotionClass : ""}
        >
          {visitedFlywheel && (
            <Suspense fallback={<div className="apple-card p-6 text-sm" style={{ color: "var(--text-secondary)" }}>Loading...</div>}>
              <FlywheelPanel
                adaptionConfigured={Boolean(status?.adaption_api_key_configured)}
                dpoCount={status?.dpo_examples_collected ?? 0}
              />
            </Suspense>
          )}
        </div>

        {/* Reviews & Failed actions Tab */}
        <div
          role="tabpanel"
          aria-labelledby="tab-hitl"
          hidden={activeTab !== "hitl"}
          className={activeTab === "hitl" ? panelMotionClass : ""}
        >
          <div className="grid gap-5 lg:grid-cols-2">
            <section className="apple-card space-y-4 p-6">
              <h3 className="font-display text-[17px] font-semibold" style={{ color: "var(--text)" }}>
                Waiting for your OK
              </h3>
              {approvals.length === 0 ? (
                <p className="text-[14px]" style={{ color: "var(--text-secondary)" }}>
                  Nothing waiting right now.
                </p>
              ) : (
                approvals.map((a) => (
                  <div key={a.id} className="apple-card-soft p-4 text-[13px]">
                    <div className="flex items-center justify-between gap-2 text-[12px]">
                      <span className="font-medium" style={{ color: "var(--text)" }}>Big payment</span>
                      <span
                        style={{
                          color:
                            a.status === "pending"
                              ? "var(--warn)"
                              : a.status === "approved"
                                ? "var(--ok)"
                                : a.status === "expired"
                                  ? "var(--text-muted)"
                                  : "var(--danger)",
                          fontWeight: 500,
                        }}
                      >
                        {a.status === "pending"
                          ? "Needs review"
                          : a.status === "approved"
                            ? "Approved"
                            : a.status === "expired"
                              ? "Expired"
                              : "Stopped"}
                      </span>
                    </div>
                    <p className="mt-2" style={{ color: "var(--text)" }}>
                      {a.action_summary}
                    </p>
                    <details className="mt-3">
                      <summary
                        className="cursor-pointer rounded-[2px] text-[12px] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--accent)]"
                        style={{ color: "var(--text-secondary)" }}
                      >
                        Details
                      </summary>
                      <pre className="code-block mt-2 max-h-[140px]">
                        {JSON.stringify(a.proposed_tool_call, null, 2)}
                      </pre>
                    </details>
                    {a.status === "pending" && (
                      <div className="mt-3 flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleApproval(a.id, "approved")}
                          className="apple-btn-primary"
                        >
                          <Check className="h-3.5 w-3.5" strokeWidth={1.8} />
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleApproval(a.id, "rejected")}
                          className="apple-btn-secondary"
                        >
                          <X className="h-3.5 w-3.5" strokeWidth={1.7} />
                          Stop and undo
                        </button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </section>

            <section className="apple-card space-y-4 p-6">
              <h3 className="font-display text-[17px] font-semibold" style={{ color: "var(--text)" }}>
                Failed actions
              </h3>
              {dlq.length === 0 ? (
                <p className="text-[14px]" style={{ color: "var(--text-secondary)" }}>
                  No failed actions.
                </p>
              ) : (
                dlq.map((d) => (
                  <div key={d.id} className="apple-card-soft p-4 text-[13px]">
                    <div className="flex items-center justify-between text-[12px]">
                      <span style={{ color: "var(--danger)", fontWeight: 500 }}>
                        {d.error_class.replace(/_/g, " ").toLowerCase()}
                      </span>
                      <span style={{ color: "var(--text-secondary)" }}>
                        {d.status === "open" ? "Open" : "Fixed"}
                      </span>
                    </div>
                    <p className="mt-1.5" style={{ color: "var(--text)" }}>
                      {d.last_error}
                    </p>
                    <div
                      className="mt-3 flex items-center justify-between text-[12px]"
                      style={{ color: "var(--text-muted)" }}
                    >
                      <span>{d.node_key.replace(/_/g, " ")}</span>
                      {d.status === "open" && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleAckDlq(d.id)}
                          className="font-medium hover:underline disabled:opacity-50"
                          style={{ color: "var(--accent)" }}
                        >
                          Mark fixed
                        </button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </section>
          </div>
        </div>
      </main>
      {!user && activeTab === "overview" && <SiteFooter onNavigate={navigateTab} />}
      {!user && activeTab === "overview" && <CookieConsent />}

      {confirmSignOut && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="signout-dialog-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[2px]"
          onClick={() => setConfirmSignOut(false)}
          onKeyDown={(e) => {
            if (e.key === "Escape") setConfirmSignOut(false);
          }}
        >
          <div
            className="apple-card w-full max-w-[360px] p-6"
            onClick={(e) => e.stopPropagation()}
          >
            <h2
              id="signout-dialog-title"
              className="font-display text-[18px] font-semibold"
              style={{ color: "var(--text)" }}
            >
              Sign out?
            </h2>
            <p className="mt-2 text-[14px]" style={{ color: "var(--text-secondary)" }}>
              Are you sure you want to sign out?
            </p>
            <div className="mt-6 flex items-center justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setConfirmSignOut(false)}
                className="apple-btn-secondary h-9 px-4 text-[13px]"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => {
                  setConfirmSignOut(false);
                  clearActiveUser();
                  setUser(null);
                  if (clerkEnabled && clerkSignOutRef.current) {
                    void clerkSignOutRef.current();
                  } else if (activeTab === "connect") {
                    navigateTab("overview");
                  }
                }}
                className="apple-btn-primary h-9 px-4 text-[13px]"
              >
                Sign out
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
