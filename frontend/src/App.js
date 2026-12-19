import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import Dashboard from './pages/Dashboard';
import AddProvider from './pages/AddProvider';
import ChatTest from './pages/ChatTest';
import Settings from './pages/Settings';
import AgentsSkills from './pages/AgentsSkills';
import Projects from './pages/Projects';
import Targets from './pages/Targets';
import TargetFormPage from './pages/TargetFormPage';
import Scans from './pages/Scans';
import ScanFormPage from './pages/ScanFormPage';
import Findings from './pages/Findings';
import Reports from './pages/Reports';
import Login from './pages/Login';
import Signup from './pages/Signup';
import { getToken } from './services/api';

// Route guard — redirect to /login when no session token is present.
function RequireAuth({ children }) {
  return getToken() ? children : <Navigate to="/login" replace />;
}

// Sidebar-only state must not rerender the authenticated route tree. Router
// context updates still reach Header and Routes through this memo boundary.
const PageContent = React.memo(function PageContent() {
  return (
    <>
      <Header />
      <main className="main-content">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/projects" element={<Projects />} />
          <Route path="/targets" element={<Targets />} />
          <Route path="/targets/new" element={<TargetFormPage />} />
          <Route path="/targets/:id/edit" element={<TargetFormPage />} />
          <Route path="/assets" element={<Navigate to="/targets" replace />} />
          <Route path="/scans" element={<Scans />} />
          <Route path="/scans/new" element={<ScanFormPage />} />
          <Route path="/scans/:runId" element={<Scans />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/compliance" element={<Navigate to="/scans" replace />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/providers" element={<Navigate to="/settings?tab=providers" replace />} />
          <Route path="/providers/add" element={<AddProvider />} />
          <Route path="/providers/:id" element={<AddProvider />} />
          <Route path="/chat" element={<ChatTest />} />
          <Route path="/agents" element={<AgentsSkills />} />
          <Route path="/settings" element={<Settings />} />
        </Routes>
      </main>
    </>
  );
});

function AppLayout({ children }) {
  const [sidebarPinned, setSidebarPinned] = React.useState(false);
  const [sidebarHovered, setSidebarHovered] = React.useState(false);
  const collapsed = !sidebarPinned && !sidebarHovered;

  return (
    <div className="app-layout">
      <Sidebar
        collapsed={collapsed}
        pinned={sidebarPinned}
        hoverExpanded={!sidebarPinned && sidebarHovered}
        onHoverChange={setSidebarHovered}
        onToggle={() => setSidebarPinned((p) => !p)}
      />
      <div
        className="main-wrapper"
        style={{
          marginLeft: collapsed ? 70 : 260,
        }}
      >
        {children}
      </div>
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <Toaster
        position="top-right"
        toastOptions={{
          style: {
            background: '#0b0b0e',
            color: '#ffffff',
            border: '1px solid #202028',
            fontFamily: "'Poppins', sans-serif",
            fontSize: '0.875rem',
            boxShadow: '0 10px 30px rgba(0, 0, 0, 0.75)',
          },
          success: { iconTheme: { primary: '#ff5018', secondary: '#0b0b0e' } },
          error: { iconTheme: { primary: '#ef4444', secondary: '#0b0b0e' } },
          duration: 4000,
        }}
      />

      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/signup" element={<Signup />} />
        <Route
          path="*"
          element={
            <RequireAuth>
              <AppLayout>
                <PageContent />
              </AppLayout>
            </RequireAuth>
          }
        />
      </Routes>
    </BrowserRouter>
  );
}
