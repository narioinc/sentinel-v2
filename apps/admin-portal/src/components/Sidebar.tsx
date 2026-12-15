import React from "react";
import {
  Building2,
  ClipboardList,
  History,
  Key,
  KeyRound,
  LogOut,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Shield,
  Users,
  X
} from "lucide-react";
import { AppSummaryDto, AuthenticatedUserDto, SystemCapabilitiesDto } from "../cedar";
import { SentinelLogo } from "./SentinelLogo";
import { AppSwitcher } from "./AppSwitcher";
import { SentinelTheme } from "../hooks/useTheme";

export type AppTabId = "versions" | "tenants" | "principals" | "keys" | "agent-mesh" | "enterprise";
export type SectionId = "apps" | "org" | "audit";

interface SidebarProps {
  apps: AppSummaryDto[];
  currentApp: AppSummaryDto | null;
  section: SectionId;
  activeTab: AppTabId;
  isAdmin: boolean;
  currentUser: AuthenticatedUserDto | null;
  capabilities?: SystemCapabilitiesDto;
  theme: SentinelTheme;
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
  onSelectApp: (appId: string) => void;
  onSelectAppTab: (tab: AppTabId) => void;
  onSelectSection: (section: SectionId) => void;
  onRegisterApp: () => void;
  onOpenSecurity: () => void;
  onSignOut: () => void;
}

interface NavItemDef {
  id: AppTabId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  badge?: string;
}

export const Sidebar: React.FC<SidebarProps> = ({
  apps,
  currentApp,
  section,
  activeTab,
  isAdmin,
  currentUser,
  capabilities,
  theme,
  collapsed,
  mobileOpen,
  onToggleCollapse,
  onCloseMobile,
  onSelectApp,
  onSelectAppTab,
  onSelectSection,
  onRegisterApp,
  onOpenSecurity,
  onSignOut
}) => {
  const showEnterprise =
    capabilities?.edition === "enterprise" && (capabilities.features?.length ?? 0) > 0;

  const appNavItems: NavItemDef[] = [
    { id: "versions", label: "Policy Versions", icon: History },
    { id: "tenants", label: "Tenants & Profiles", icon: Building2 },
    { id: "principals", label: "M2M & JIT Roles", icon: KeyRound },
    { id: "keys", label: "API Keys", icon: Key },
    { id: "agent-mesh", label: "Agent Mesh", icon: Network },
    ...(showEnterprise
      ? [{ id: "enterprise" as AppTabId, label: "Enterprise", icon: Shield, badge: "EE" }]
      : [])
  ];

  const isDark = theme === "dark";

  const navItemClass = (isActive: boolean) =>
    isActive
      ? "bg-blue-50 text-blue-700 dark:bg-blue-500/15 dark:text-blue-300 font-medium"
      : "text-gray-600 dark:text-gray-400 hover:bg-gray-100/90 dark:hover:bg-[#1D212A] hover:text-gray-900 dark:hover:text-gray-100 font-normal";

  const iconClass = (isActive: boolean) =>
    isActive
      ? "text-blue-600 dark:text-blue-400"
      : "text-gray-400 dark:text-gray-500 group-hover:text-gray-600 dark:group-hover:text-gray-300";

  const sidebarContent = (
    <aside
      data-testid="sentinel-sidebar"
      className={`sentinel-sidebar flex flex-col h-full bg-[#F7F8FA] dark:bg-[#13161C] text-gray-800 dark:text-gray-200 border-r border-gray-200 dark:border-[#262A33] select-none ${
        collapsed ? "w-[68px]" : "w-64"
      }`}
    >
      {/* Brand Header */}
      <div className="h-[52px] px-3.5 flex items-center justify-between border-b border-gray-200 dark:border-[#262A33] shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <SentinelLogo className="w-6 h-6 shrink-0" darkSurface={isDark} />
          {!collapsed && (
            <span className="font-medium tracking-tight text-[15px] text-gray-900 dark:text-gray-100 truncate">
              Sentinel
            </span>
          )}
        </div>

        {/* Desktop collapse toggle */}
        <button
          type="button"
          onClick={onToggleCollapse}
          data-testid="sidebar-collapse-toggle"
          className="hidden lg:inline-flex p-1.5 rounded-md text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:bg-gray-200/60 dark:hover:bg-[#1D212A] transition"
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
        </button>

        {/* Mobile close button */}
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden inline-flex p-1.5 rounded-md text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:bg-gray-200/60 dark:hover:bg-[#1D212A] transition"
          aria-label="Close navigation menu"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Application Switcher */}
      <AppSwitcher
        apps={apps}
        currentApp={currentApp}
        collapsed={collapsed}
        isAdmin={isAdmin}
        onSelectApp={(appId) => {
          onSelectApp(appId);
          onCloseMobile();
        }}
        onRegisterApp={() => {
          onRegisterApp();
          onCloseMobile();
        }}
      />

      {/* Navigation Groups */}
      <nav className="flex-1 overflow-y-auto px-2.5 py-3.5 space-y-5" aria-label="Primary Navigation">
        {/* APPLICATION Group */}
        <div>
          {!collapsed && (
            <div className="px-2.5 mb-1.5 text-[11px] font-medium uppercase tracking-wider text-gray-400 dark:text-gray-500">
              Application
            </div>
          )}
          <div className="space-y-0.5">
            {appNavItems.map((item) => {
              const Icon = item.icon;
              const isActive = section === "apps" && activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectAppTab(item.id);
                    onCloseMobile();
                  }}
                  title={collapsed ? item.label : undefined}
                  className={`group w-full flex items-center gap-2.5 rounded-md text-[13px] transition ${
                    collapsed ? "justify-center px-2 py-2" : "px-2.5 py-2"
                  } ${navItemClass(isActive)}`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${iconClass(isActive)}`} />
                  {!collapsed && (
                    <>
                      <span className="truncate flex-1 text-left">{item.label}</span>
                      {item.badge && (
                        <span className="px-1.5 py-0.5 text-[10px] font-medium rounded bg-violet-100 text-violet-700 dark:bg-violet-500/20 dark:text-violet-300">
                          {item.badge}
                        </span>
                      )}
                    </>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* ORGANIZATION Group (Admin-only) */}
        {isAdmin && (
          <div>
            {!collapsed && (
              <div className="px-2.5 mb-1.5 text-[11px] font-medium uppercase tracking-wider text-gray-400 dark:text-gray-500">
                Organization
              </div>
            )}
            <div className="space-y-0.5">
              <button
                type="button"
                onClick={() => {
                  onSelectSection("org");
                  onCloseMobile();
                }}
                title={collapsed ? "Members & Access" : undefined}
                className={`group w-full flex items-center gap-2.5 rounded-md text-[13px] transition ${
                  collapsed ? "justify-center px-2 py-2" : "px-2.5 py-2"
                } ${navItemClass(section === "org")}`}
              >
                <Users className={`w-4 h-4 shrink-0 ${iconClass(section === "org")}`} />
                {!collapsed && <span className="truncate flex-1 text-left">Members &amp; Access</span>}
              </button>

              <button
                type="button"
                onClick={() => {
                  onSelectSection("audit");
                  onCloseMobile();
                }}
                title={collapsed ? "Audit Trail" : undefined}
                className={`group w-full flex items-center gap-2.5 rounded-md text-[13px] transition ${
                  collapsed ? "justify-center px-2 py-2" : "px-2.5 py-2"
                } ${navItemClass(section === "audit")}`}
              >
                <ClipboardList className={`w-4 h-4 shrink-0 ${iconClass(section === "audit")}`} />
                {!collapsed && <span className="truncate flex-1 text-left">Audit Trail</span>}
              </button>
            </div>
          </div>
        )}
      </nav>

      {/* Clean Minimal User Footer (single theme toggle lives in TopBar) */}
      {currentUser && (
        <div className="p-2.5 border-t border-gray-200 dark:border-[#262A33] shrink-0">
          <div className={`flex items-center gap-1.5 ${collapsed ? "flex-col" : ""}`}>
            <button
              type="button"
              onClick={onOpenSecurity}
              className={`flex items-center gap-2 rounded-md hover:bg-gray-200/60 dark:hover:bg-[#1D212A] transition min-w-0 ${
                collapsed ? "p-2 justify-center w-full" : "flex-1 px-2 py-1.5 text-left"
              }`}
              title="Security & 2FA Settings"
            >
              <Shield
                className={`w-4 h-4 shrink-0 ${
                  currentUser.totpEnabled ? "text-emerald-600 dark:text-emerald-400" : "text-amber-500"
                }`}
              />
              {!collapsed && (
                <div className="flex items-center gap-1.5 min-w-0 flex-1">
                  <span className="text-[13px] font-medium text-gray-800 dark:text-gray-200 truncate">
                    {currentUser.displayName}
                  </span>
                  <span className="shrink-0 px-1.5 py-0.5 text-[10px] font-medium rounded bg-gray-200/80 text-gray-600 dark:bg-[#262A33] dark:text-gray-300">
                    {currentUser.role}
                  </span>
                </div>
              )}
            </button>

            <button
              type="button"
              onClick={onSignOut}
              className={`rounded-md text-gray-400 hover:text-gray-700 dark:hover:text-gray-200 hover:bg-gray-200/60 dark:hover:bg-[#1D212A] transition ${
                collapsed ? "p-2 w-full flex justify-center" : "p-1.5 shrink-0"
              }`}
              title="Sign Out"
              aria-label="Sign Out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}
    </aside>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <div className="hidden lg:flex shrink-0 h-screen sticky top-0">{sidebarContent}</div>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/40 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{sidebarContent}</div>
        </div>
      )}
    </>
  );
};
