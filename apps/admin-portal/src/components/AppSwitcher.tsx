import React, { useEffect, useRef, useState } from "react";
import { AlertTriangle, Check, ChevronDown, Layers, Plus, Search } from "lucide-react";
import { AppSummaryDto } from "../cedar";

interface AppSwitcherProps {
  apps: AppSummaryDto[];
  currentApp: AppSummaryDto | null;
  collapsed: boolean;
  isAdmin: boolean;
  onSelectApp: (appId: string) => void;
  onRegisterApp: () => void;
}

export const AppSwitcher: React.FC<AppSwitcherProps> = ({
  apps,
  currentApp,
  collapsed,
  isAdmin,
  onSelectApp,
  onRegisterApp
}) => {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", handleOutside);
    document.addEventListener("keydown", handleKey);
    return () => {
      document.removeEventListener("mousedown", handleOutside);
      document.removeEventListener("keydown", handleKey);
    };
  }, [open]);

  const filteredApps = apps.filter((app) => {
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      app.displayName.toLowerCase().includes(q) ||
      app.appId.toLowerCase().includes(q) ||
      app.namespace.toLowerCase().includes(q)
    );
  });

  const initials = currentApp
    ? currentApp.displayName
        .split(/\s+/)
        .slice(0, 2)
        .map((w) => w[0]?.toUpperCase() ?? "")
        .join("")
    : "—";

  return (
    <div ref={containerRef} className="relative px-3 py-3 border-b border-gray-200 dark:border-[#262A33]">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        data-testid="app-switcher-trigger"
        title={currentApp ? `${currentApp.displayName} (v${currentApp.activeVersion})` : "Select Application"}
        className={`w-full rounded-lg border border-gray-200 dark:border-[#262A33] bg-white dark:bg-[#161920] hover:border-gray-300 dark:hover:border-[#374151] transition text-left ${
          collapsed ? "p-2 flex items-center justify-center" : "px-3 py-2"
        }`}
      >
        {collapsed ? (
          <span className="w-7 h-7 rounded-md bg-blue-600 text-white text-xs font-medium flex items-center justify-center">
            {initials}
          </span>
        ) : currentApp ? (
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5 min-w-0 flex-1">
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  currentApp.isRolledBack ? "bg-amber-500" : "bg-emerald-500"
                }`}
              />
              <div className="min-w-0 flex-1">
                <div className="text-[13px] font-medium text-gray-900 dark:text-gray-100 truncate">
                  {currentApp.displayName}
                </div>
                <div className="text-[11px] font-mono text-gray-500 dark:text-gray-400 truncate">
                  <span>v{currentApp.activeVersion}</span> · <span>{currentApp.namespace}</span>
                </div>
              </div>
            </div>
            <ChevronDown
              className={`w-4 h-4 text-gray-400 shrink-0 transition-transform ${open ? "rotate-180" : ""}`}
            />
          </div>
        ) : (
          <div className="flex items-center justify-between text-xs text-gray-500 dark:text-gray-400">
            <span className="flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5" /> No applications
            </span>
            <ChevronDown className="w-4 h-4" />
          </div>
        )}
      </button>

      {open && (
        <div
          data-testid="app-switcher-menu"
          className={`absolute z-50 mt-1.5 rounded-lg bg-white dark:bg-[#161920] border border-gray-200 dark:border-[#262A33] shadow-lg overflow-hidden ${
            collapsed ? "left-16 top-2 w-72" : "left-3 right-3"
          }`}
        >
          <div className="px-3 py-2 border-b border-gray-100 dark:border-[#262A33] flex items-center justify-between">
            <span className="text-[11px] font-medium text-gray-500 dark:text-gray-400">
              Applications ({apps.length})
            </span>
          </div>

          {apps.length > 4 && (
            <div className="p-2 border-b border-gray-100 dark:border-[#262A33]">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-gray-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter applications..."
                  className="w-full pl-8 pr-2.5 py-1.5 text-xs rounded-md bg-gray-50 dark:bg-[#111318] border border-gray-200 dark:border-[#262A33] text-gray-900 dark:text-gray-100 placeholder:text-gray-400 focus:outline-none focus:border-blue-500"
                />
              </div>
            </div>
          )}

          <div className="max-h-64 overflow-y-auto py-1">
            {filteredApps.length === 0 ? (
              <div className="px-3 py-4 text-center text-xs text-gray-500">No matching applications.</div>
            ) : (
              filteredApps.map((app) => {
                const selected = app.appId === currentApp?.appId;
                return (
                  <button
                    key={app.appId}
                    type="button"
                    onClick={() => {
                      onSelectApp(app.appId);
                      setOpen(false);
                      setSearch("");
                    }}
                    className={`w-full text-left px-3 py-2 flex items-start justify-between gap-2 transition ${
                      selected
                        ? "bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300"
                        : "text-gray-700 dark:text-gray-300 hover:bg-gray-50 dark:hover:bg-[#1D212A]"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5">
                        <span className="text-xs font-medium truncate">{app.displayName}</span>
                        <span className="shrink-0 text-[11px] font-mono text-emerald-700 dark:text-emerald-400">
                          v{app.activeVersion}
                        </span>
                        {app.isRolledBack && <AlertTriangle className="w-3 h-3 text-amber-500 shrink-0" />}
                      </div>
                      <div className="text-[11px] font-mono text-gray-500 dark:text-gray-400 truncate mt-0.5">
                        {app.appId} · {app.namespace}
                      </div>
                    </div>
                    {selected && <Check className="w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />}
                  </button>
                );
              })
            )}
          </div>

          {isAdmin && (
            <div className="p-2 border-t border-gray-100 dark:border-[#262A33] bg-gray-50 dark:bg-[#111318]">
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  onRegisterApp();
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium transition"
              >
                <Plus className="w-3.5 h-3.5" /> Register application
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
