import { useEffect } from "react";
import { NavLink, Route, Routes, useLocation } from "react-router-dom";

import type { Overview } from "./api/types";
import { useApi } from "./api/useApi";
import { DemoBanner } from "./components/DemoBanner";
import { AssetDetailPage } from "./pages/AssetDetailPage";
import { AssetsPage } from "./pages/AssetsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { FindingsPage } from "./pages/FindingsPage";
import { NotFoundPage } from "./pages/NotFoundPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ScansPage } from "./pages/ScansPage";
import { ScopePage } from "./pages/ScopePage";

const NAV = [
  { to: "/", label: "Dashboard", end: true },
  { to: "/findings", label: "Findings" },
  { to: "/assets", label: "Assets" },
  { to: "/scans", label: "Scans" },
  { to: "/scope", label: "Authorized scope" },
  { to: "/reports", label: "Reports" },
];

export function App() {
  // Re-read on navigation so the demo banner reflects the current data.
  const { pathname } = useLocation();
  const overview = useApi<Overview>("/overview");
  const reloadOverview = overview.reload;
  useEffect(() => reloadOverview(), [pathname, reloadOverview]);

  return (
    <>
      <header className="app-header">
        <a className="brand" href="/">
          <img src="/favicon.svg" alt="" width={24} height={24} />
          SecureStart
        </a>
        <nav className="nav" aria-label="Main">
          {NAV.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end}>
              {item.label}
            </NavLink>
          ))}
        </nav>
      </header>
      <DemoBanner overview={overview.data} />
      <main>
        <Routes>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/findings/:id" element={<FindingDetailPage />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/assets/:id" element={<AssetDetailPage />} />
          <Route path="/scans" element={<ScansPage />} />
          <Route path="/scope" element={<ScopePage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </main>
    </>
  );
}
