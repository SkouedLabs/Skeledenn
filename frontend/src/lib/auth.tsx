import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { AUTH_EXPIRED_EVENT, api } from "./api-client";

export type User = {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  source: "local" | "ldap" | "oidc";
  role: "user" | "admin";
  disabled: boolean;
  mfa_enabled: boolean;
  must_change_password: boolean;
  created_at: string;
  last_login_at: string | null;
};

export type Providers = { local: boolean; ldap: boolean; oidc: boolean };

export type Me =
  | { authenticated: false; providers: Providers }
  | { authenticated: true; stage: "mfa"; providers: Providers }
  | {
      authenticated: true;
      stage: "active";
      auth_method: string;
      pending: string[];
      permissions: string[];
      user: User;
      providers: Providers;
    };

export type ActiveMe = Extract<Me, { stage: "active" }>;

type AuthState = {
  me: Me | null;
  refresh: () => Promise<Me>;
  logout: () => Promise<void>;
};

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);

  const refresh = useCallback(async () => {
    const value = await api<Me>("/auth/me");
    setMe(value);
    return value;
  }, []);

  const logout = useCallback(async () => {
    await api("/auth/logout", { method: "POST" }).catch(() => undefined);
    await refresh().catch(() => undefined);
  }, [refresh]);

  useEffect(() => {
    refresh().catch(() => setMe({ authenticated: false, providers: { local: true, ldap: false, oidc: false } }));
    const onExpired = () => void refresh().catch(() => undefined);
    window.addEventListener(AUTH_EXPIRED_EVENT, onExpired);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, onExpired);
  }, [refresh]);

  const value = useMemo(() => ({ me, refresh, logout }), [me, refresh, logout]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth outside AuthProvider");
  return value;
}

/** The signed-in user; only call below RequireAuth. */
export function useActiveMe(): ActiveMe {
  const { me } = useAuth();
  if (!me || !me.authenticated || me.stage !== "active") throw new Error("useActiveMe without an active session");
  return me;
}

export function can(me: ActiveMe, permission: string): boolean {
  return me.permissions.includes(permission);
}
