import {
  Activity,
  Boxes,
  CircleHelp,
  ClipboardCheck,
  FileLock,
  GitBranch,
  House,
  KeyRound,
  ListChecks,
  Menu,
  Package,
  Plug,
  Moon,
  ScrollText,
  ShieldCheck,
  Sun,
  Ticket,
  Timer,
  Bell,
  FileChartColumn,
  SlidersHorizontal,
  X
} from "lucide-react";
import { Suspense, lazy, useEffect, useRef, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useAuth } from "./auth";
import { Brand } from "./components/ui";
import { HomePage } from "./pages/HomePage";
import { AccessProvider } from "./hooks/useAccess";
import { useConsoleView } from "./hooks/useConsoleView";
import { resolveInitialDarkTheme, saveThemePreference } from "./lib/theme";

const HelpPage = lazy(() => import("./pages/HelpPage").then((m) => ({ default: m.HelpPage })));
const OverviewPage = lazy(() => import("./pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const CollectorsPage = lazy(() => import("./pages/CollectorsPage").then((m) => ({ default: m.CollectorsPage })));
const CollectorDetailPage = lazy(() =>
  import("./pages/CollectorsPage").then((m) => ({ default: m.CollectorDetailPage }))
);
const PipelinesPage = lazy(() => import("./pages/PipelinesPage").then((m) => ({ default: m.PipelinesPage })));
const ApprovalsPage = lazy(() => import("./pages/ApprovalsPage").then((m) => ({ default: m.ApprovalsPage })));
const AccessPage = lazy(() => import("./pages/AccessPage").then((m) => ({ default: m.AccessPage })));
const AuditPage = lazy(() => import("./pages/AuditPage").then((m) => ({ default: m.AuditPage })));
const JobsPage = lazy(() => import("./pages/JobsPage").then((m) => ({ default: m.JobsPage })));
const PrivacyProfilesPage = lazy(() =>
  import("./pages/PrivacyProfilesPage").then((m) => ({ default: m.PrivacyProfilesPage }))
);
const PoliciesPage = lazy(() => import("./pages/PoliciesPage").then((m) => ({ default: m.PoliciesPage })));
const SetupPage = lazy(() => import("./pages/SetupPage").then((m) => ({ default: m.SetupPage })));
const EnrolmentPage = lazy(() => import("./pages/EnrolmentPage").then((m) => ({ default: m.EnrolmentPage })));
const SourcesPage = lazy(() => import("./pages/SourcesPage").then((m) => ({ default: m.SourcesPage })));
const PacksPage = lazy(() => import("./pages/PacksPage").then((m) => ({ default: m.PacksPage })));
const EndpointControlsPage = lazy(() =>
  import("./pages/EndpointControlsPage").then((m) => ({ default: m.EndpointControlsPage }))
);

const navItems = [
  { to: "/", label: "Home", icon: House },
  { to: "/alerts", label: "Alerts", icon: Bell },
  { to: "/reports", label: "Reports", icon: FileChartColumn },
  { to: "/overview", label: "Overview", icon: Activity },
  { to: "/setup", label: "Setup", icon: ListChecks },
  { to: "/collectors", label: "Collectors", icon: Boxes },
  { to: "/controls", label: "Controls", icon: SlidersHorizontal },
  { to: "/sources", label: "Sources", icon: Plug },
  { to: "/packs", label: "Packs", icon: Package },
  { to: "/pipelines", label: "Pipelines", icon: GitBranch },
  { to: "/approvals", label: "Approvals", icon: ClipboardCheck },
  { to: "/enrolment", label: "Enrolment", icon: Ticket },
  { to: "/policies", label: "Policies", icon: ShieldCheck },
  { to: "/privacy-profiles", label: "Privacy profiles", icon: FileLock },
  { to: "/jobs", label: "Jobs", icon: Timer },
  { to: "/access", label: "Access", icon: KeyRound },
  { to: "/audit", label: "Audit", icon: ScrollText },
  { to: "/help", label: "Help", icon: CircleHelp }
];

export function App() {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const [dark, setDark] = useState(resolveInitialDarkTheme);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const authInFlight = useRef(false);
  const mounted = useRef(true);
  const { accountName, authenticated, development, signIn, signOut } = useAuth();
  const view = useConsoleView(authenticated);
  const location = useLocation();
  const simplePaths = ["/", "/alerts", "/reports", "/help"];
  const technical = !simplePaths.includes(location.pathname.replace(/\/+$/, "") || "/");

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    setAuthError(null);
  }, [authenticated]);

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  async function runAuth(action: () => Promise<void>, fallbackMessage: string) {
    if (authInFlight.current) {
      return;
    }
    authInFlight.current = true;
    setAuthBusy(true);
    setAuthError(null);
    try {
      await action();
    } catch (caught) {
      if (mounted.current) {
        setAuthError(caught instanceof Error && caught.message.trim() ? caught.message : fallbackMessage);
      }
    } finally {
      authInFlight.current = false;
      if (mounted.current) {
        setAuthBusy(false);
      }
    }
  }

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    saveThemePreference(dark);
  }, [dark]);

  useEffect(() => {
    if (!menuOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMenuOpen(false);
        menuButtonRef.current?.focus();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [menuOpen]);

  if (!authenticated) {
    return (
      <main className="sign-in-shell">
        <div className="sign-in-panel">
          <Brand />
          <h1>Sign in to Bower</h1>
          <p>
            Use your organisation’s Microsoft Entra ID account. Access is granted
            through assigned Bower app roles.
          </p>
          {authError && (
            <div className="alert alert--danger" role="alert">
              {authError}
            </div>
          )}
          <button
            className="button button--primary"
            type="button"
            disabled={authBusy}
            onClick={() => void runAuth(signIn, "Sign-in did not complete. Try again.")}
          >
            {authBusy ? "Signing in…" : "Sign in with Entra ID"}
          </button>
        </div>
      </main>
    );
  }

  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <header className="mobile-header">
        <Brand />
        <button
          ref={menuButtonRef}
          className="icon-button"
          type="button"
          aria-label={menuOpen ? "Close navigation" : "Open navigation"}
          aria-expanded={menuOpen}
          aria-controls="side-navigation"
          onClick={() => setMenuOpen((value) => !value)}
        >
          {menuOpen ? <X aria-hidden="true" /> : <Menu aria-hidden="true" />}
        </button>
      </header>

      {menuOpen && (
        <div
          className="side-rail-backdrop"
          aria-hidden="true"
          onClick={() => setMenuOpen(false)}
        />
      )}

      <aside id="side-navigation" className={`side-rail${menuOpen ? " side-rail--open" : ""}`}>
        <Brand />
        <nav aria-label="Primary navigation">
          {navItems.filter(item => view.detailed || simplePaths.includes(item.to)).map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              onClick={() => setMenuOpen(false)}
            >
              <Icon aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
        <div className="rail-footer">
          {view.access && <button className="rail-action" type="button" aria-pressed={view.detailed} onClick={view.toggle}>
            <SlidersHorizontal aria-hidden="true" />
            <span>{view.detailed ? "Use simple view" : "Show technical pages"}</span>
          </button>}
          <button
            className="rail-action"
            type="button"
            aria-pressed={dark}
            onClick={() => setDark((value) => !value)}
          >
            {dark ? <Sun aria-hidden="true" /> : <Moon aria-hidden="true" />}
            <span>{dark ? "Light mode" : "Dark mode"}</span>
          </button>
          <div className="identity-block">
            <span className="identity-name">{view.access?.displayName || accountName || "Not signed in"}</span>
            <span className="identity-mode">{development ? "Development auth" : "Entra ID"}</span>
          </div>
          <button
            className="text-button"
            type="button"
            disabled={authBusy}
            onClick={() =>
              void runAuth(
                authenticated ? signOut : signIn,
                authenticated ? "Sign-out did not complete. Try again." : "Sign-in did not complete. Try again."
              )
            }
          >
            {authBusy
              ? authenticated
                ? "Signing out…"
                : "Signing in…"
              : authenticated
                ? "Sign out"
                : "Sign in"}
          </button>
        </div>
      </aside>

      <main id="main-content" tabIndex={-1}>
        {development && (
          <div className="development-banner" role="status">
            Development authentication active. Never enable this mode in production.
          </div>
        )}
        {authError && (
          <div className="alert alert--danger" role="alert">
            {authError}
          </div>
        )}
        {view.error && <div className="alert alert--danger" role="alert">
          Your access could not be checked. Technical pages are unavailable.{" "}
          <button className="button button--secondary" type="button" onClick={view.retry}>Retry access check</button>
        </div>}
        {view.loading && technical ? <p role="status" aria-label="Loading">Checking your access…</p> : !view.detailed && technical ? (
          <section className="sheet section-gap sheet-body" aria-labelledby="technical-pages-title">
            <h1 id="technical-pages-title">Technical details are hidden</h1>
            <p>Simple view shows Home, Alerts and Reports. You can show the technical pages to read more detail. Your permissions stay the same.</p>
            <button className="button button--primary" type="button" disabled={!view.access} onClick={view.toggle}>Show this technical page</button>
          </section>
        ) : (
          <AccessProvider
            data={view.access}
            loading={view.loading}
            error={view.error ? "Could not check your permissions." : null}
            reload={view.retry}
          >
            <Suspense fallback={<p role="status" aria-label="Loading">Loading page…</p>}>
              <Routes>
                <Route path="/" element={<HomePage />} />
                <Route path="/alerts" element={<HomePage view="alerts" />} />
                <Route path="/reports" element={<HomePage view="reports" />} />
                <Route path="/overview" element={<OverviewPage />} />
                <Route path="/setup" element={<SetupPage />} />
                <Route path="/collectors" element={<CollectorsPage />} />
                <Route path="/collectors/:id" element={<CollectorDetailPage />} />
                <Route path="/controls" element={<EndpointControlsPage />} />
                <Route path="/sources" element={<SourcesPage />} />
                <Route path="/packs" element={<PacksPage />} />
                <Route path="/pipelines" element={<PipelinesPage />} />
                <Route path="/approvals" element={<ApprovalsPage />} />
                <Route path="/enrolment" element={<EnrolmentPage />} />
                <Route path="/policies" element={<PoliciesPage />} />
                <Route path="/privacy-profiles" element={<PrivacyProfilesPage />} />
                <Route path="/jobs" element={<JobsPage />} />
                <Route path="/access" element={<AccessPage />} />
                <Route path="/audit" element={<AuditPage />} />
                <Route path="/help" element={<HelpPage />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Suspense>
          </AccessProvider>
        )}
      </main>
    </div>
  );
}
