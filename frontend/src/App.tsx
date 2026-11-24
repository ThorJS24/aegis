import { useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router";
import { Layout } from "./components/Layout";
import { BootScreen } from "./components/NetworkActivity";
import { PageSkeleton } from "./components/ui";
import { LiveProvider, useAuth } from "./lib/state";
import type { Me } from "./lib/types";
import { ForceChange, Login, MfaGate, Setup, useSetupStatus } from "./pages/Auth";

const Framework = lazy(() => import("./pages/Framework"));
const Frameworks = lazy(() => import("./pages/Frameworks"));
const Policies = lazy(() => import("./pages/Policies"));
const Tasks = lazy(() => import("./pages/Tasks"));
const Metrics = lazy(() => import("./pages/Metrics"));
const NetworkMap = lazy(() => import("./pages/NetworkMap"));
const Crypto = lazy(() => import("./pages/Crypto"));
const People = lazy(() => import("./pages/People"));
const Surface = lazy(() => import("./pages/Surface"));
const Vulns = lazy(() => import("./pages/Vulns"));
const Privacy = lazy(() => import("./pages/Privacy"));
const Registers = lazy(() => import("./pages/Registers"));
const Soa = lazy(() => import("./pages/Soa"));
const Treatment = lazy(() => import("./pages/Treatment"));
const Continuity = lazy(() => import("./pages/Continuity"));
const Awareness = lazy(() => import("./pages/Awareness"));
const Checklists = lazy(() => import("./pages/Checklists"));
const EmailCheck = lazy(() => import("./pages/EmailCheck"));
const Detections = lazy(() => import("./pages/Detections"));
const Malware = lazy(() => import("./pages/Malware"));
const Cases = lazy(() => import("./pages/Cases"));
const Inbox = lazy(() => import("./pages/Inbox"));
const Summary = lazy(() => import("./pages/Summary"));
const Assets = lazy(() => import("./pages/Assets"));
const Overview = lazy(() => import("./pages/Overview"));
const Risks = lazy(() => import("./pages/Risks"));
const Controls = lazy(() => import("./pages/Controls"));
const Compliance = lazy(() => import("./pages/Compliance"));
const Legal = lazy(() => import("./pages/Legal"));
const LegalReview = lazy(() => import("./pages/LegalReview"));
const PublicStatus = lazy(() => import("./pages/PublicStatus"));
const PublicBriefing = lazy(() => import("./pages/PublicBriefing"));
const Briefings = lazy(() => import("./pages/Briefings"));
const LabPage = lazy(() => import("./pages/LabPage"));
const Invite = lazy(() => import("./pages/Invite"));
const SelfChecks = lazy(() => import("./pages/SelfChecks"));
const Roadmap = lazy(() => import("./pages/Roadmap"));
const Procedures = lazy(() => import("./pages/Procedures"));
const Siem = lazy(() => import("./pages/Siem"));
const Incidents = lazy(() => import("./pages/Incidents"));
const Audit = lazy(() => import("./pages/Audit"));
const PresenterNotes = lazy(() => import("./pages/PresenterNotes"));
const LessonPrint = lazy(() => import("./pages/LessonPrint"));
const Learn = lazy(() => import("./pages/Learn"));
const Protocols = lazy(() => import("./pages/Protocols"));
const Architecture = lazy(() => import("./pages/Architecture"));
const Scope = lazy(() => import("./pages/Scope"));
const Brief = lazy(() => import("./pages/Brief"));
const Design = lazy(() => import("./pages/Design"));
const SettingsPage = lazy(() => import("./pages/Settings"));
const NotFound = lazy(() => import("./pages/NotFound"));

const Loading = () => <div className="p-6"><PageSkeleton /></div>;

/** The one page that needs no sign-in is decided before any sign-in check runs. */
export default function App() {
  if (window.location.pathname.startsWith("/status/")) {
    return <Suspense fallback={<Loading />}><Routes><Route path="/status/:token" element={<PublicStatus />} /></Routes></Suspense>;
  }
  if (window.location.pathname.startsWith("/b/")) {
    return <Suspense fallback={<Loading />}><Routes><Route path="/b/:token" element={<PublicBriefing />} /></Routes></Suspense>;
  }
  if (window.location.pathname.startsWith("/invite/")) {
    return <Suspense fallback={<Loading />}><Routes><Route path="/invite/:token" element={<Invite />} /></Routes></Suspense>;
  }
  return <AuthedApp />;
}

function AuthedApp() {
  const qc = useQueryClient();
  const me = useAuth();
  const status = useSetupStatus();
  const onAuthed = (user: Me) => { qc.setQueryData(["me"], user); };

  if (me.isLoading || status.isLoading) return <BootScreen />;
  if (!me.data) {
    if (status.data?.setup_needed) return <Setup profiles={status.data.profiles} onAuthed={onAuthed} />;
    return <Login onAuthed={onAuthed} />;
  }
  if (me.data.must_change) return <ForceChange me={me.data} />;
  if (me.data.mfa_setup_required) return <MfaGate me={me.data} />;

  return (
    <LiveProvider>
      <Suspense fallback={<Loading />}>
        <Routes>
          <Route path="presenter-notes" element={<PresenterNotes />} />
          <Route path="lab/:kind" element={<LabPage me={me.data} />} />
          <Route element={<Layout me={me.data} />}>
            <Route index element={<Overview me={me.data} />} />
            <Route path="framework" element={<Framework />}>
              <Route index element={<Navigate to="risks" replace />} />
              <Route path="risks" element={<Risks me={me.data} />} />
              <Route path="controls" element={<Controls me={me.data} />} />
              <Route path="frameworks" element={<Frameworks />} />
              <Route path="compliance" element={<Compliance />} />
              <Route path="policies" element={<Policies me={me.data} />} />
              <Route path="roadmap" element={<Roadmap me={me.data} />} />
              <Route path="tasks" element={<Tasks me={me.data} />} />
              <Route path="procedures" element={<Procedures />} />
              <Route path="metrics" element={<Metrics me={me.data} />} />
              <Route path="treatment" element={<Treatment me={me.data} />} />
              <Route path="continuity" element={<Continuity me={me.data} />} />
              <Route path="awareness" element={<Awareness me={me.data} />} />
              <Route path="checklists" element={<Checklists me={me.data} />} />
              <Route path="summary" element={<Summary me={me.data} />} />
              <Route path="soa" element={<Soa me={me.data} />} />
              <Route path="selfchecks" element={<SelfChecks me={me.data} />} />
            </Route>
            {["risks", "controls", "compliance", "roadmap", "procedures"].map((p) => <Route key={p} path={p} element={<Navigate to={`/framework/${p}`} replace />} />)}
            <Route path="legal" element={<Legal />} />
            <Route path="legal/review" element={<LegalReview me={me.data} />} />
            <Route path="privacy" element={<Privacy me={me.data} />} />
            <Route path="registers" element={<Registers me={me.data} />} />
            <Route path="registers/:name" element={<Registers me={me.data} />} />
            <Route path="network" element={<NetworkMap me={me.data} />} />
            <Route path="people" element={<People me={me.data} />} />
            <Route path="surface" element={<Surface me={me.data} />} />
            <Route path="crypto" element={<Crypto me={me.data} />} />
            <Route path="vulns" element={<Vulns me={me.data} />} />
            <Route path="email" element={<EmailCheck me={me.data} />} />
            <Route path="detections" element={<Detections me={me.data} />} />
            <Route path="malware" element={<Malware />} />
            <Route path="cases" element={<Cases me={me.data} />} />
            <Route path="cases/:id" element={<Cases me={me.data} />} />
            <Route path="inbox" element={<Inbox />} />
            <Route path="siem" element={<Siem me={me.data} />} />
            <Route path="incidents" element={<Incidents me={me.data} />} />
            <Route path="incidents/:id" element={<Incidents me={me.data} />} />
            <Route path="assets" element={<Assets me={me.data} />} />
            <Route path="sources" element={<Navigate to="/assets" replace />} />
            <Route path="audit" element={<Audit me={me.data} />} />
            <Route path="briefings" element={<Briefings me={me.data} />} />
            <Route path="learn" element={<Learn me={me.data} />} />
            <Route path="learn/print" element={<LessonPrint />} />
            <Route path="protocols" element={<Protocols me={me.data} />} />
            <Route path="architecture" element={<Architecture />} />
            <Route path="organisation" element={<Brief />} />
            <Route path="scope" element={<Scope />} />
            <Route path="design" element={<Design />} />
            <Route path="settings" element={<SettingsPage me={me.data} />} />
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </Suspense>
    </LiveProvider>
  );
}
