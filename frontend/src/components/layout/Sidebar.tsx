import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Clock,
  Cpu,
  FileSearch,
  FileText,
  FolderKanban,
  LayoutGrid,
  Lock,
  Network,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { BrandLogo } from '../common/BrandLogo';

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_GROUPS = [
  {
    label: 'Command',
    items: [
      { name: 'Dashboard', path: '/dashboard', icon: LayoutGrid },
      { name: 'Investigations', path: '/investigations', icon: FolderKanban },
    ],
  },
  {
    label: 'Modules',
    items: [
      { name: 'Evidence Vault', path: '/evidence', icon: FileSearch },
      { name: 'Attack Graph', path: '/graph', icon: Network },
      { name: 'Timeline', path: '/timeline', icon: Clock },
      { name: 'Threat Alerts', path: '/threats', icon: ShieldAlert },
      { name: 'AI Copilot', path: '/assistant', icon: Cpu },
      { name: 'Reports', path: '/reports', icon: FileText },
    ],
  },
  {
    label: 'Governance',
    items: [{ name: 'Settings & Audit', path: '/settings', icon: Settings }],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}) => {
  const renderNavContent = (isCompact: boolean, isMobile = false) => (
    <div className="flex flex-col h-full bg-carbon-925 border-r border-line-subtle">
      {/* Brand Row */}
      <div
        className={`h-14 flex items-center border-b border-line-subtle px-4 ${
          isCompact ? 'justify-center' : 'justify-between'
        }`}
      >
        <BrandLogo compact={isCompact} />
        {isMobile && (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation"
            className="tn-btn-icon lg:hidden"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      {/* Grouped Navigation */}
      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="space-y-1">
            {!isCompact && (
              <div className="px-3 pb-1.5 tn-section-label">{group.label}</div>
            )}
            {group.items.map((item) => (
              <NavLink
                key={item.path}
                to={item.path}
                onClick={isMobile ? onCloseMobile : undefined}
                title={isCompact ? item.name : undefined}
                className={({ isActive }) =>
                  `relative flex items-center gap-3 rounded-xl text-[13px] font-medium transition-all duration-150 group ${
                    isCompact ? 'justify-center px-2 py-2.5' : 'px-3 py-2'
                  } ${
                    isActive
                      ? 'bg-pulse-400/10 text-pulse-300'
                      : 'text-ink-400 hover:text-ink-100 hover:bg-carbon-850'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full bg-pulse-400"
                      />
                    )}
                    <item.icon
                      className={`w-[17px] h-[17px] flex-shrink-0 transition-colors ${
                        isActive
                          ? 'text-pulse-400'
                          : 'text-ink-500 group-hover:text-ink-200'
                      }`}
                    />
                    {!isCompact && <span className="truncate">{item.name}</span>}
                  </>
                )}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>

      {/* Vault Status & Collapse Toggle */}
      <div className="p-3 border-t border-line-subtle space-y-2.5">
        {!isCompact && (
          <div className="p-3 rounded-xl bg-carbon-900 border border-line-subtle space-y-1.5">
            <div className="flex items-center justify-between text-[10px] font-mono">
              <span className="text-ink-400 flex items-center gap-1.5">
                <Lock className="w-3 h-3 text-pulse-400" />
                CAS VAULT
              </span>
              <span className="text-mint-400 font-semibold inline-flex items-center gap-1">
                <Activity className="w-2.5 h-2.5" />
                SHA-256
              </span>
            </div>
            <div className="text-[10px] font-mono text-ink-500">
              Content-addressed · Read-only
            </div>
          </div>
        )}

        {!isMobile && (
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={isCompact ? 'Expand sidebar' : 'Collapse sidebar'}
            className="w-full flex items-center justify-center gap-2 py-2 rounded-xl border border-line-subtle bg-carbon-900 hover:bg-carbon-850 hover:border-line-strong text-[11px] font-mono text-ink-400 hover:text-ink-100 transition-colors"
          >
            {isCompact ? (
              <ChevronRight className="w-4 h-4" />
            ) : (
              <>
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Collapse Rail</span>
              </>
            )}
          </button>
        )}
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Rail */}
      <aside
        className={`hidden lg:flex flex-col flex-shrink-0 z-20 transition-[width] duration-200 ease-out ${
          collapsed ? 'w-[72px]' : 'w-[252px]'
        }`}
      >
        {renderNavContent(collapsed, false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 lg:hidden flex animate-fade-in"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={onCloseMobile}
          />
          <aside className="relative z-10 w-[264px] max-w-[85vw] h-full shadow-modal">
            {renderNavContent(false, true)}
          </aside>
        </div>
      )}
    </>
  );
};
