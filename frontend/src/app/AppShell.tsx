import { useEffect, useState } from "react";
import {
  Bot,
  Home,
  KeyRound,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Settings,
  SlidersHorizontal,
  Users,
  type LucideIcon,
} from "lucide-react";
import { NavLink, Outlet, useNavigate } from "react-router";
import { BrandLink } from "../components/ui/Brand";
import { config } from "../lib/config";
import { can, useActiveMe, useAuth } from "../lib/auth";
import { t, type MessageKey } from "../lib/i18n";

type Theme = "system" | "light" | "dark";

export function applyTheme(theme: Theme) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;
}

function useStored<T extends string>(key: string, fallback: T): [T, (v: T) => void] {
  const [value, setValue] = useState<T>(() => (localStorage.getItem(key) as T | null) ?? fallback);
  return [
    value,
    (v: T) => {
      localStorage.setItem(key, v);
      setValue(v);
    },
  ];
}

const MAIN: { to: string; label: MessageKey; icon: LucideIcon; permission: string }[] = [
  { to: "/", label: "nav.home", icon: Home, permission: "account:read" },
  { to: "/assistant", label: "nav.assistant", icon: Bot, permission: "assistant:use" },
  { to: "/account", label: "nav.account", icon: KeyRound, permission: "account:read" },
];
const ADMIN: { to: string; label: MessageKey; icon: LucideIcon; permission: string }[] = [
  { to: "/admin/users", label: "nav.users", icon: Users, permission: "users:read" },
  { to: "/admin/audit", label: "nav.audit", icon: ScrollText, permission: "audit:read" },
  { to: "/admin/system", label: "nav.system", icon: Settings, permission: "system:read" },
  { to: "/admin/settings", label: "nav.settings", icon: SlidersHorizontal, permission: "settings:read" },
];

export function AppShell() {
  const me = useActiveMe();
  const { logout } = useAuth();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useStored<"0" | "1">("sidebar.collapsed", "0");
  const [theme, setTheme] = useStored<Theme>("theme", "system");
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => applyTheme(theme), [theme]);

  const admin = ADMIN.filter((i) => can(me, i.permission));
  const link = (i: (typeof MAIN)[number]) => (
    <li key={i.to}>
      <NavLink to={i.to} end={i.to === "/"} title={t(i.label)}>
        <span className="nav-icon" aria-hidden="true">
          <i.icon />
        </span>
        <span className="nav-label">{t(i.label)}</span>
      </NavLink>
    </li>
  );

  return (
    <div className={`shell ${collapsed === "1" ? "shell-collapsed" : ""}`}>
      <a className="skip-link" href="#main">
        {t("nav.skip")}
      </a>
      <header className="topbar">
        <BrandLink />
        <div className="topbar-right">
          <select
            aria-label={t("theme.label")}
            value={theme}
            onChange={(e) => setTheme(e.target.value as Theme)}
            className="theme-select"
          >
            <option value="system">{t("theme.system")}</option>
            <option value="light">{t("theme.light")}</option>
            <option value="dark">{t("theme.dark")}</option>
          </select>
          <div className="user-menu">
            <button
              type="button"
              className="btn btn-ghost"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((x) => !x)}
              onKeyDown={(e) => e.key === "Escape" && setMenuOpen(false)}
            >
              {me.user.display_name || me.user.username} ▾
            </button>
            {menuOpen ? (
              <ul role="menu" className="menu" onClick={() => setMenuOpen(false)}>
                <li role="none">
                  <NavLink role="menuitem" to="/account">
                    {t("nav.account")}
                  </NavLink>
                </li>
                <li role="none">
                  <button
                    role="menuitem"
                    type="button"
                    onClick={async () => {
                      await logout();
                      navigate("/login");
                    }}
                  >
                    {t("auth.signOut")}
                  </button>
                </li>
              </ul>
            ) : null}
          </div>
        </div>
      </header>
      <nav className="sidebar" aria-label={t("nav.main")}>
        <ul className="nav-list">{MAIN.filter((i) => can(me, i.permission)).map(link)}</ul>
        {admin.length ? (
          <>
            <p className="nav-group">{t("nav.admin")}</p>
            <ul className="nav-list">{admin.map(link)}</ul>
          </>
        ) : null}
        <button
          type="button"
          className="collapse"
          aria-label={collapsed === "1" ? t("nav.expand") : t("nav.collapse")}
          onClick={() => setCollapsed(collapsed === "1" ? "0" : "1")}
        >
          <span className="nav-icon" aria-hidden="true">
            {collapsed === "1" ? <PanelLeftOpen /> : <PanelLeftClose />}
          </span>
          <span className="nav-label">{collapsed === "1" ? t("nav.expand") : t("nav.collapse")}</span>
        </button>
      </nav>
      <main id="main" className="content" tabIndex={-1}>
        <Outlet />
      </main>
      <footer className="footer">v{config.version}</footer>
    </div>
  );
}
