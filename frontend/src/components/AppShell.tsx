"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { motion } from "motion/react";
import PrismBackground from "@/components/PrismBackground";

function readCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}

const MAIN_LINKS = [
  { href: "/", label: "Dashboard", icon: "◈" },
  { href: "/studio", label: "AI Studio", icon: "✦" },
  { href: "/templates", label: "Catalog", icon: "⬡" },
  { href: "/policies", label: "Policies", icon: "☰" },
];

const OPS_LINKS = [
  { href: "/agents", label: "Agents", icon: "◎" },
  { href: "/runs", label: "Results", icon: "▣" },
  { href: "/findings", label: "Findings", icon: "⚠" },
  { href: "/healing", label: "Self-Healing", icon: "♻" },
  { href: "/standards", label: "Standards", icon: "◇" },
  { href: "/custom-standards", label: "Custom Standards", icon: "❖" },
  { href: "/settings", label: "Settings", icon: "⚙" },
];

const ADMIN_LINKS = [
  { href: "/orgs", label: "Organizations", icon: "🏢" },
  { href: "/audit", label: "Audit Log", icon: "🧾" },
];

export default function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<{ email: string; role: string } | null>(null);

  useEffect(() => {
    const email = readCookie("user_email");
    const role = readCookie("role");
    setUser(email ? { email, role: role || "viewer" } : null);
  }, [pathname]);

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    setUser(null);
    router.push("/login");
    router.refresh();
  }

  // The marketing landing owns its full-bleed canvas — no shell, no prism.
  if (pathname.startsWith("/welcome")) {
    return <>{children}</>;
  }

  // Auth screens render on a bare, atmospheric canvas without the sidebar.
  if (pathname.startsWith("/login") || pathname.startsWith("/signup")) {
    return <div className="auth-shell">{children}</div>;
  }

  return (
    <div className="app-shell">
      <PrismBackground />

      <motion.aside
        className="sidebar"
        initial={{ x: -24, opacity: 0 }}
        animate={{ x: 0, opacity: 1 }}
        transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
      >
        <Link href="/" className="brand-block">
          <span className="brand-mark">◈</span>
          <div>
            <div className="brand-title">NOMARCH</div>
            <div className="brand-sub">Guardrailed Compliance</div>
          </div>
        </Link>

        <nav className="side-nav">
          <div className="nav-section">Intelligence</div>
          {MAIN_LINKS.map((link) => (
            <NavItem key={link.href} link={link} active={isActive(pathname, link.href)} />
          ))}
          <div className="nav-section">Operations</div>
          {OPS_LINKS.map((link) => (
            <NavItem key={link.href} link={link} active={isActive(pathname, link.href)} />
          ))}
          {user?.role === "superadmin" && (
            <>
              <div className="nav-section">Administration</div>
              {ADMIN_LINKS.map((link) => (
                <NavItem key={link.href} link={link} active={isActive(pathname, link.href)} />
              ))}
            </>
          )}
        </nav>

        <div className="sidebar-footer">
          {user ? (
            <>
              <div className="session-user" title={user.email}>
                <span className="session-dot" />
                <span className="session-email">{user.email}</span>
              </div>
              <button type="button" className="btn secondary small" onClick={signOut}>
                Sign out
              </button>
            </>
          ) : (
            <Link href="/login" className="btn secondary small">
              Sign in
            </Link>
          )}
        </div>
      </motion.aside>

      <motion.main
        className="main-content"
        key={pathname}
        initial={{ opacity: 0, y: 16 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
      >
        {children}
      </motion.main>
    </div>
  );
}

function isActive(pathname: string, href: string) {
  return href === "/" ? pathname === "/" : pathname.startsWith(href);
}

function NavItem({
  link,
  active,
}: {
  link: { href: string; label: string; icon: string };
  active: boolean;
}) {
  return (
    <Link href={link.href} className={active ? "side-link active" : "side-link"}>
      {active && (
        <motion.span
          layoutId="side-active"
          className="side-active-bar"
          transition={{ type: "spring", stiffness: 400, damping: 32 }}
        />
      )}
      <span className="side-icon">{link.icon}</span>
      <span>{link.label}</span>
    </Link>
  );
}
