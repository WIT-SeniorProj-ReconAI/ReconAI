import { useCallback, useEffect, useState } from "react";
import { Settings } from "lucide-react";
import { getMe, logout as logoutUser, type User } from "./api/recon";
import { Button } from "./components/ui/Button";
import { AuthScreen } from "./features/auth/AuthScreen";
import { AnalysisPanel } from "./features/analysis/AnalysisPanel";
import { useAnalysisWorkflow } from "./features/analysis/useAnalysisWorkflow";
import { ModuleResultsPanel } from "./features/results/ModuleResultsPanel";
import {
  ScanDetailShell,
  type DetailTab,
} from "./features/scans/ScanDetailShell";
import { PastScansPanel } from "./features/scans/PastScansPanel";
import { TargetsPanel } from "./features/scans/TargetsPanel";
import { useScanDashboard } from "./features/scans/useScanDashboard";
import { SettingsDialog } from "./features/settings/SettingsDialog";

function AuthenticatedDashboard({
  user,
  onUserChange,
  onLogoutComplete,
}: {
  user: User;
  onUserChange: (user: User) => void;
  onLogoutComplete: (message?: string) => void;
}) {
  const [selectedScan, setSelectedScan] = useState<string | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>("analysis");
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleAuthExpired = useCallback(() => {
    onLogoutComplete("Please sign in to continue.");
  }, [onLogoutComplete]);

  const scanDashboard = useScanDashboard({
    user,
    selectedScan,
    onAuthExpired: handleAuthExpired,
    onError: setError,
  });

  const analysisWorkflow = useAnalysisWorkflow({
    user,
    selectedScan,
    scans: scanDashboard.scans,
    refresh: scanDashboard.refresh,
  });

  function openScan(scanId: string) {
    setSelectedScan(scanId);
    setDetailTab("analysis");
  }

  async function queueScan(targetId: string) {
    const scan = await scanDashboard.queueScan(targetId);
    openScan(scan.id);
  }

  async function onLogout() {
    await logoutUser().catch(() => undefined);
    setSelectedScan(null);
    setDetailTab("analysis");
    setError(null);
    onLogoutComplete();
  }

  function closeSelectedScan() {
    setSelectedScan(null);
    setDetailTab("analysis");
  }

  return (
    <div className="mx-auto max-w-7xl space-y-4 px-3 py-3">
      <header>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-3xl font-bold">ReconAI</h1>
            <p className="text-sm text-gray-500">
              Queue scans, inspect module output, and run an AI analysis with CVE lookup.
            </p>
          </div>
          <div className="flex items-center gap-2 text-sm">
            <span className="text-gray-500">{user.email}</span>
            <Button
              variant="neutral"
              onClick={() => setSettingsOpen(true)}
              icon={<Settings className="h-3.5 w-3.5" aria-hidden="true" />}
            >
              Settings
            </Button>
            <Button variant="neutral" onClick={onLogout}>
              Logout
            </Button>
          </div>
        </div>
      </header>

      {error && (
        <div className="rounded border border-red-300 bg-red-50 px-4 py-2 text-sm text-red-700">
          {error}
        </div>
      )}

      {settingsOpen && (
        <SettingsDialog
          user={user}
          models={analysisWorkflow.models}
          currentModel={analysisWorkflow.model}
          onClose={() => setSettingsOpen(false)}
          onModelChange={analysisWorkflow.setModel}
          onUserChange={onUserChange}
        />
      )}

      <div className="flex flex-col gap-4 lg:flex-row">
        <aside
          className={`space-y-5 transition-[width] duration-500 ease-out lg:shrink-0 ${
            selectedScan ? "lg:w-[440px]" : "lg:w-full"
          }`}
        >
          <TargetsPanel
            targets={scanDashboard.targets}
            onAddTarget={scanDashboard.addTarget}
            onQueueScan={queueScan}
            onError={setError}
            onClearError={() => setError(null)}
          />
          <PastScansPanel
            scans={scanDashboard.scans}
            pagedScans={scanDashboard.pagedScans}
            selectedScan={selectedScan}
            scanPage={scanDashboard.scanPage}
            scanPageCount={scanDashboard.scanPageCount}
            onOpenScan={openScan}
            onPageChange={scanDashboard.setScanPage}
          />
        </aside>

        <ScanDetailShell
          selectedScan={selectedScan}
          detailTab={detailTab}
          onTabChange={setDetailTab}
          onClose={closeSelectedScan}
        >
          {selectedScan && detailTab === "analysis" && (
            <AnalysisPanel
              selectedScan={selectedScan}
              models={analysisWorkflow.models}
              model={analysisWorkflow.model}
              analysis={analysisWorkflow.analysis}
              analyzing={analysisWorkflow.analyzing}
              streamText={analysisWorkflow.streamText}
              streamStatus={analysisWorkflow.streamStatus}
              streamBoxRef={analysisWorkflow.streamBoxRef}
              cveById={analysisWorkflow.cveById}
              verifiedCount={analysisWorkflow.verifiedCount}
              analysisLocked={analysisWorkflow.analysisLocked}
              analysisLockMessage={analysisWorkflow.analysisLockMessage}
              analysisButtonLabel={analysisWorkflow.analysisButtonLabel}
              onModelChange={analysisWorkflow.setModel}
              onRerun={analysisWorkflow.rerun}
            />
          )}
          {detailTab === "results" && (
            <ModuleResultsPanel results={scanDashboard.results} />
          )}
        </ScanDetailShell>
      </div>
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [bootstrapped, setBootstrapped] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  useEffect(() => {
    getMe()
      .then((u) => setUser(u))
      .catch(() => setUser(null))
      .finally(() => setBootstrapped(true));
  }, []);

  function handleAuthenticated(nextUser: User) {
    setAuthNotice(null);
    setUser(nextUser);
  }

  function handleLogoutComplete(message?: string) {
    setUser(null);
    setAuthNotice(message ?? null);
  }

  if (!bootstrapped) {
    return <div className="mx-auto max-w-4xl p-6 text-sm text-gray-500">Loading...</div>;
  }

  if (!user) {
    return <AuthScreen initialError={authNotice} onAuthenticated={handleAuthenticated} />;
  }

  return (
    <AuthenticatedDashboard
      user={user}
      onUserChange={setUser}
      onLogoutComplete={handleLogoutComplete}
    />
  );
}
