import type { ReactNode } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router";
import { Skeleton, ToastProvider } from "../components/ui/ui";
import { AccountPage } from "../features/account/pages/AccountPage";
import { AuditPage } from "../features/admin/pages/AuditPage";
import { SettingsPage } from "../features/admin/pages/SettingsPage";
import { SystemPage } from "../features/admin/pages/SystemPage";
import { UsersPage } from "../features/admin/pages/UsersPage";
import { AssistantPage } from "../features/assistant/pages/AssistantPage";
import { LoginPage } from "../features/auth/pages/LoginPage";
import { SetupPage } from "../features/auth/pages/SetupPage";
import { HomePage } from "../features/home/pages/HomePage";
import { AuthProvider, useAuth } from "../lib/auth";
import { AppShell } from "./AppShell";

/** Gate for the signed-in area: login first, then any pending step (password change, MFA enrolment). */
function RequireAuth({ children }: { children: ReactNode }) {
  const { me } = useAuth();
  const location = useLocation();
  if (me === null) return <Skeleton lines={6} />;
  if (!me.authenticated || me.stage !== "active") {
    const next = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?next=${next}`} replace />;
  }
  if (me.pending.length) return <Navigate to="/setup" replace />;
  return children;
}

function RequirePermission({ permission, children }: { permission: string; children: ReactNode }) {
  const { me } = useAuth();
  if (!me?.authenticated || me.stage !== "active" || !me.permissions.includes(permission))
    return <Navigate to="/" replace />;
  return children;
}

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <ToastProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/setup" element={<SetupPage />} />
            <Route
              element={
                <RequireAuth>
                  <AppShell />
                </RequireAuth>
              }
            >
              <Route index element={<HomePage />} />
              <Route path="assistant" element={<AssistantPage />} />
              <Route path="account" element={<AccountPage />} />
              <Route
                path="admin/users"
                element={
                  <RequirePermission permission="users:read">
                    <UsersPage />
                  </RequirePermission>
                }
              />
              <Route
                path="admin/audit"
                element={
                  <RequirePermission permission="audit:read">
                    <AuditPage />
                  </RequirePermission>
                }
              />
              <Route
                path="admin/system"
                element={
                  <RequirePermission permission="system:read">
                    <SystemPage />
                  </RequirePermission>
                }
              />
              <Route
                path="admin/settings"
                element={
                  <RequirePermission permission="settings:read">
                    <SettingsPage />
                  </RequirePermission>
                }
              />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </ToastProvider>
      </AuthProvider>
    </BrowserRouter>
  );
}
