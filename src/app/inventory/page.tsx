"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  AlertCircle,
  Archive,
  ChevronRight,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { NavBar, Footer, formatProviderLabel } from "@/app/page";
import { ApiConfigDialog } from "@/components/api-config-dialog";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useInventory } from "@/hooks/use-inventory";
import { useLLMConfig } from "@/hooks/use-llm-config";
import {
  getRiskScoreBandColor,
  inventoryStore,
  MAX_ENTRIES,
  RISK_SCORE_TOOLTIP,
  type InventoryEntry,
  type InventoryRisk,
  type InventoryThreatItem,
} from "@/lib/inventory";
import { toast } from "sonner";

type SeverityFilter = "All" | InventoryRisk;
type InventoryViewMode = "recent" | "byApp";

const RISK_ORDER: Record<InventoryRisk, number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
};

const SEVERITY_BADGE_CLASS: Record<InventoryRisk, string> = {
  Critical: "bg-red-600 text-white",
  High: "bg-orange-700 text-white",
  Medium: "bg-slate-700 text-white",
  Low: "bg-slate-500 text-white",
};

function formatRelativeTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "recently";
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 60) return "just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} ${diffMin === 1 ? "min" : "mins"} ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} ${diffHr === 1 ? "hr" : "hrs"} ago`;
  const diffDays = Math.floor(diffHr / 24);
  if (diffDays < 30) return `${diffDays} ${diffDays === 1 ? "day" : "days"} ago`;
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export default function InventoryPage() {
  const { config, envConfigured, save } = useLLMConfig();
  const [configOpen, setConfigOpen] = useState(false);
  const { entries, loading, error, remove, clear, refresh } = useInventory();
  const prefersReducedMotion = useReducedMotion();

  const [viewMode, setViewMode] = useState<InventoryViewMode>("recent");
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [filterByEntry, setFilterByEntry] = useState<
    Record<string, SeverityFilter>
  >({});
  const [deleteTarget, setDeleteTarget] = useState<InventoryEntry | null>(null);
  const [clearDialogOpen, setClearDialogOpen] = useState(false);

  const displayedEntries = useMemo(() => {
    if (viewMode === "recent") return entries;
    const latestByApp = new Map<string, InventoryEntry>();
    for (const entry of entries) {
      const key = entry.appName.trim().toLowerCase();
      if (!latestByApp.has(key)) {
        latestByApp.set(key, entry);
      }
    }
    return Array.from(latestByApp.values());
  }, [entries, viewMode]);

  const summary = useMemo(() => {
    const distinctApps = new Set<string>();
    let totalThreats = 0;
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;

    for (const entry of displayedEntries) {
      distinctApps.add(entry.appName.trim().toLowerCase());
      for (const threat of entry.threats) {
        totalThreats++;
        if (threat.risk === "Critical") critical++;
        else if (threat.risk === "High") high++;
        else if (threat.risk === "Medium") medium++;
        else if (threat.risk === "Low") low++;
      }
    }

    return {
      applications:
        viewMode === "byApp" ? distinctApps.size : displayedEntries.length,
      totalThreats,
      critical,
      high,
      medium,
      low,
    };
  }, [displayedEntries, viewMode]);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const setEntryFilter = (id: string, filter: SeverityFilter) => {
    setFilterByEntry((prev) => ({
      ...prev,
      [id]: filter,
    }));
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    const ok = await remove(target.id);
    if (ok) {
      toast.success(`Removed ${target.appName} from inventory`);
    }
  };

  const handleConfirmClearAll = async () => {
    setClearDialogOpen(false);
    await clear();
    setExpandedIds({});
    setFilterByEntry({});
    toast.success("Cleared threat model inventory");
  };

  const backendMode = inventoryStore.backend;

  return (
    <main className="min-h-screen flex flex-col bg-background">
      <NavBar
        envConfigured={envConfigured}
        configured={!!config}
        providerLabel={
          config ? formatProviderLabel(config.provider, config.model) : null
        }
        onOpenConfig={() => {
          if (!envConfigured) setConfigOpen(true);
        }}
      />

      <section className="flex-1 pt-6 pb-8 sm:pt-8 sm:pb-12">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 fade-in">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 sm:gap-4 mb-5">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-eyebrow text-neutral-500 mb-1.5">
                <span className="gold-bar" aria-hidden="true" />
                <span>INVENTORY</span>
              </div>
              <div className="flex items-center gap-2.5">
                <Archive
                  className="w-[18px] h-[18px] text-brand-800 shrink-0"
                  aria-hidden="true"
                />
                <h1 className="text-title sm:text-xl font-semibold text-neutral-900">
                  Threat Model Inventory
                </h1>
              </div>
              <p className="text-xs sm:text-sm text-neutral-500 mt-1 leading-relaxed">
                Saved threat models with per-application severity counts. Select a row to view its threats.
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0 sm:mt-5">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={loading || entries.length === 0}
                onClick={() => setClearDialogOpen(true)}
                className="rounded-full border-neutral-300 text-neutral-700 hover:border-red-600/40 hover:text-red-600 h-9 px-3.5 text-xs sm:text-sm whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5 shrink-0" />
                Clear all
              </Button>
            </div>
          </div>

          <div className="mb-5">
            <div
              role="tablist"
              aria-label="Inventory view mode"
              className="inline-flex items-center p-1 rounded-full border border-neutral-200 bg-white"
            >
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "recent"}
                onClick={() => setViewMode("recent")}
                className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45 ${
                  viewMode === "recent"
                    ? "bg-brand-50 text-brand-800 border border-brand-800/45"
                    : "text-neutral-600 hover:text-neutral-900 border border-transparent"
                }`}
              >
                Recent runs
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={viewMode === "byApp"}
                onClick={() => setViewMode("byApp")}
                className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45 ${
                  viewMode === "byApp"
                    ? "bg-brand-50 text-brand-800 border border-brand-800/45"
                    : "text-neutral-600 hover:text-neutral-900 border border-transparent"
                }`}
              >
                By application
              </button>
            </div>
          </div>

          {error && (
            <div className="mb-6 flex items-center justify-between gap-3 p-4 rounded-xl bg-red-50 border border-red-200 text-red-900">
              <div className="flex items-start sm:items-center gap-3 min-w-0">
                <AlertCircle className="w-5 h-5 shrink-0 mt-0.5 sm:mt-0" />
                <span className="text-sm break-words">{error}</span>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void refresh()}
                className="rounded-full border-red-300 text-red-900 hover:bg-red-100 shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Retry
              </Button>
            </div>
          )}

          {loading ? (
            <InventorySkeleton />
          ) : (
            <>
              <SummaryTiles summary={summary} viewMode={viewMode} />

              {displayedEntries.length === 0 ? (
                <EmptyInventoryState />
              ) : (
                <div className="space-y-3 mt-5">
                  {displayedEntries.map((entry) => {
                    const isOpen = !!expandedIds[entry.id];
                    const activeFilter = filterByEntry[entry.id] ?? "All";
                    return (
                      <InventoryEntryCard
                        key={entry.id}
                        entry={entry}
                        isOpen={isOpen}
                        activeFilter={activeFilter}
                        prefersReducedMotion={!!prefersReducedMotion}
                        onToggle={() => toggleExpand(entry.id)}
                        onFilterChange={(next) =>
                          setEntryFilter(entry.id, next)
                        }
                        onRequestDelete={() => setDeleteTarget(entry)}
                      />
                    );
                  })}
                </div>
              )}

              <div className="mt-6 flex items-center gap-2 text-xs text-neutral-500">
                <ShieldCheck
                  className="w-4 h-4 text-gold-700 shrink-0"
                  aria-hidden="true"
                />
                <span>
                  {backendMode === "api"
                    ? "Stored in the organisation inventory. Access is governed by your permissions."
                    : `Stored in this browser tab's memory only. Cleared on refresh. Last ${MAX_ENTRIES} kept.`}
                </span>
              </div>
            </>
          )}
        </div>
      </section>

      <Footer />

      {!envConfigured && (
        <ApiConfigDialog
          open={configOpen}
          onOpenChange={setConfigOpen}
          current={config}
          onSave={save}
        />
      )}

      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
      >
        <DialogContent className="sm:max-w-md rounded-2xl">
          <DialogHeader className="text-left">
            <DialogTitle className="text-base font-semibold text-neutral-900">
              Delete threat model
            </DialogTitle>
            <DialogDescription className="text-xs sm:text-sm text-neutral-500 leading-relaxed">
              Remove{" "}
              <span className="font-medium text-neutral-900">
                {deleteTarget?.appName}
              </span>{" "}
              from the inventory? This action cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2 sm:gap-2 mt-2">
            <Button
              type="button"
              variant="outline"
              onClick={() => setDeleteTarget(null)}
              className="rounded-full border-neutral-300"
            >
              Cancel
            </Button>
            <Button
              type="button"
              onClick={() => void handleConfirmDelete()}
              className="rounded-full bg-red-600 hover:bg-red-700 text-white"
            >
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={clearDialogOpen} onOpenChange={setClearDialogOpen}>
        <DialogContent className="sm:max-w-md rounded-2xl">
          <DialogHeader className="text-left">
            <DialogTitle className="text-base font-semibold text-neutral-900">
              Clear threat model inventory
            </DialogTitle>
            <DialogDescription className="text-xs sm:text-sm text-neutral-500 leading-relaxed">
              Remove all {entries.length} saved threat{" "}
              {entries.length === 1 ? "model" : "models"} from this inventory?
              This action cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2 sm:gap-2 mt-2">
            <Button
              type="button"
              variant="outline"
              onClick={() => setClearDialogOpen(false)}
              className="rounded-full border-neutral-300"
            >
              Cancel
            </Button>
            <Button
              type="button"
              onClick={() => void handleConfirmClearAll()}
              className="rounded-full bg-red-600 hover:bg-red-700 text-white"
            >
              Clear all
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </main>
  );
}

function SummaryTiles({
  summary,
  viewMode,
}: {
  summary: {
    applications: number;
    totalThreats: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  viewMode: InventoryViewMode;
}) {
  const tiles: Array<{
    label: string;
    sublabel?: string;
    value: number;
    dot?: string;
    criticalAccent?: boolean;
  }> = [
    { label: "APPLICATIONS", value: summary.applications },
    {
      label:
        viewMode === "recent" ? "ALL RECENT RUNS \u00b7" : "BY APPLICATION \u00b7",
      sublabel: "THREATS",
      value: summary.totalThreats,
    },
    {
      label: "CRITICAL",
      value: summary.critical,
      dot: "bg-red-600",
      criticalAccent: summary.critical > 0,
    },
    { label: "HIGH", value: summary.high, dot: "bg-orange-700" },
    { label: "MEDIUM", value: summary.medium, dot: "bg-slate-700" },
    { label: "LOW", value: summary.low, dot: "bg-slate-500" },
  ];

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2.5 sm:gap-3">
      {tiles.map((tile) => (
        <div
          key={tile.label}
          className="relative p-3.5 sm:p-4 apple-card hover:border-brand-800/15 flex flex-col justify-between"
        >
          {tile.criticalAccent && (
            <span
              aria-hidden="true"
              className="pointer-events-none absolute left-0 top-3 bottom-3 w-[3px] rounded-r-full bg-red-600"
            />
          )}
          <div className="text-[11px] font-semibold uppercase tracking-[0.08em] text-neutral-500 mb-2 leading-tight">
            <div className="flex items-center gap-1.5">
              {tile.dot && (
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${tile.dot}`}
                  aria-hidden="true"
                />
              )}
              <span>{tile.label}</span>
            </div>
            {tile.sublabel && <div className="mt-0.5">{tile.sublabel}</div>}
          </div>
          <div className="text-2xl font-semibold tabular-nums text-neutral-900">
            {tile.value}
          </div>
        </div>
      ))}
    </div>
  );
}

function InventoryEntryCard({
  entry,
  isOpen,
  activeFilter,
  prefersReducedMotion,
  onToggle,
  onFilterChange,
  onRequestDelete,
}: {
  entry: InventoryEntry;
  isOpen: boolean;
  activeFilter: SeverityFilter;
  prefersReducedMotion: boolean;
  onToggle: () => void;
  onFilterChange: (filter: SeverityFilter) => void;
  onRequestDelete: () => void;
}) {
  const panelId = `inventory-panel-${entry.id}`;

  const sortedThreats = useMemo(() => {
    return [...entry.threats].sort((a, b) => {
      const rankDiff = RISK_ORDER[a.risk] - RISK_ORDER[b.risk];
      if (rankDiff !== 0) return rankDiff;
      return a.id.localeCompare(b.id, undefined, { numeric: true });
    });
  }, [entry.threats]);

  const filteredThreats = useMemo(() => {
    if (activeFilter === "All") return sortedThreats;
    return sortedThreats.filter((t) => t.risk === activeFilter);
  }, [sortedThreats, activeFilter]);

  const { counts } = entry;

  return (
    <Card
      className={`p-0 gap-0 apple-card overflow-hidden transition-colors ${
        isOpen ? "border-brand-800/20" : "hover:border-brand-800/15"
      }`}
    >
      <div
        className={`flex items-start md:items-center justify-between gap-2 px-4 py-3.5 sm:px-5 sm:py-4 ${
          isOpen ? "border-b border-neutral-200" : ""
        }`}
      >
        <button
          type="button"
          aria-expanded={isOpen}
          aria-controls={panelId}
          onClick={onToggle}
          className="flex-1 min-w-0 text-left flex flex-col md:flex-row md:items-center justify-between gap-2.5 md:gap-4 rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45"
        >
          <div className="flex items-start sm:items-center gap-2.5 min-w-0">
            <ChevronRight
              className={`w-4 h-4 text-neutral-400 shrink-0 mt-0.5 sm:mt-0 transition-transform duration-200 ${
                isOpen ? "rotate-90" : ""
              }`}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-semibold text-neutral-900 text-sm sm:text-base break-words">
                  {entry.appName}
                </span>
              </div>
              <div className="text-xs sm:text-sm text-neutral-500 mt-0.5">
                STRIDE threat model &middot; {entry.appType} &middot;{" "}
                {formatRelativeTimestamp(entry.createdAt)}
              </div>
            </div>
          </div>

          <div className="flex items-center justify-between md:justify-end gap-4 pl-6 md:pl-0 shrink-0">
            <div className="flex items-center gap-1.5 flex-wrap">
              {counts.critical > 0 && (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium tabular-nums bg-red-600 text-white">
                  {counts.critical} Crit
                </span>
              )}
              {counts.high > 0 && (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium tabular-nums bg-orange-700 text-white">
                  {counts.high} High
                </span>
              )}
              {counts.medium > 0 && (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium tabular-nums bg-slate-100 text-slate-700 border border-slate-200">
                  {counts.medium} Med
                </span>
              )}
              {counts.low > 0 && (
                <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-medium tabular-nums bg-neutral-50 text-slate-500 border border-neutral-200">
                  {counts.low} Low
                </span>
              )}
            </div>
            <span className="text-sm font-semibold tabular-nums text-neutral-900 ml-2">
              {counts.total}
            </span>
          </div>
        </button>

        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onRequestDelete();
          }}
          aria-label={`Delete ${entry.appName}`}
          title={`Delete ${entry.appName}`}
          className="p-1.5 rounded-lg text-neutral-400 hover:text-red-600 transition-colors shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45"
        >
          <Trash2 className="w-4 h-4" />
        </button>
      </div>

      <AnimatePresence initial={false}>
        {isOpen && (
          <motion.div
            id={panelId}
            initial={
              prefersReducedMotion ? { opacity: 1 } : { height: 0, opacity: 0 }
            }
            animate={
              prefersReducedMotion
                ? { opacity: 1 }
                : { height: "auto", opacity: 1 }
            }
            exit={
              prefersReducedMotion ? { opacity: 0 } : { height: 0, opacity: 0 }
            }
            transition={{ duration: prefersReducedMotion ? 0 : 0.2 }}
            className="overflow-hidden bg-neutral-50/40"
          >
            <div className="p-4 sm:p-5 flex flex-col md:flex-row gap-5 md:gap-6">
              <div className="md:w-[210px] shrink-0 flex flex-col items-center md:items-start gap-3.5">
                <div className="flex items-center gap-3 w-full justify-center md:justify-start">
                  <SeverityDonut counts={counts} />
                  <div
                    title={RISK_SCORE_TOOLTIP}
                    className="flex flex-col items-center justify-center px-3.5 py-2.5 rounded-2xl bg-neutral-100/80 border border-neutral-200/80"
                  >
                    <span
                      className={`text-lg font-semibold tabular-nums leading-none ${getRiskScoreBandColor(
                        entry.riskScore
                      )}`}
                    >
                      {entry.riskScore}
                    </span>
                    <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-neutral-500 mt-1">
                      SCORE
                    </span>
                  </div>
                </div>

                <div
                  role="radiogroup"
                  aria-label={`Filter threats for ${entry.appName}`}
                  className="flex flex-wrap gap-1.5 w-full"
                >
                  {(
                    [
                      { level: "All" as const, count: counts.total },
                      { level: "Critical" as const, count: counts.critical },
                      { level: "High" as const, count: counts.high },
                      { level: "Medium" as const, count: counts.medium },
                      { level: "Low" as const, count: counts.low },
                    ] as const
                  )
                    .filter((item) => item.level === "All" || item.count > 0)
                    .map((item) => {
                      const selected = activeFilter === item.level;
                      return (
                        <button
                          key={item.level}
                          type="button"
                          role="radio"
                          aria-checked={selected}
                          onClick={() => onFilterChange(item.level)}
                          className={`px-2.5 py-1 rounded-full text-xs transition-colors border tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45 ${
                            selected
                              ? "bg-brand-50 border-brand-800/60 text-brand-800 font-medium"
                              : "bg-white border-neutral-200 text-neutral-700 hover:border-neutral-400"
                          }`}
                        >
                          {item.level} {item.count}
                        </button>
                      );
                    })}
                </div>
              </div>

              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2 mb-2.5">
                  <h3 className="text-sm font-semibold text-neutral-900 tabular-nums">
                    Threats ({filteredThreats.length}/{counts.total})
                  </h3>
                </div>

                {filteredThreats.length === 0 ? (
                  <div className="rounded-lg bg-white border border-neutral-200 py-8 px-4 text-center text-xs sm:text-sm text-neutral-500">
                    No {activeFilter.toLowerCase()} threats.
                  </div>
                ) : (
                  <div className="max-h-[420px] overflow-y-auto thin-scrollbar space-y-2 pr-1">
                    {filteredThreats.map((threat) => (
                      <InventoryThreatRow key={threat.id} threat={threat} />
                    ))}
                  </div>
                )}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </Card>
  );
}

function InventoryThreatRow({ threat }: { threat: InventoryThreatItem }) {
  return (
    <div className="bg-white rounded-lg border border-neutral-200 hover:border-brand-800/15 transition-colors px-3.5 py-2.5 flex items-center justify-between gap-3">
      <div className="flex items-center gap-2.5 min-w-0 flex-1">
        <span className="font-mono text-xs text-gold-700 shrink-0">
          {threat.id}
        </span>
        <span
          title={threat.title}
          className="text-xs sm:text-sm text-neutral-900 truncate"
        >
          {threat.title}
        </span>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        <span
          className={`text-xs px-2 py-0.5 rounded-full font-medium ${
            SEVERITY_BADGE_CLASS[threat.risk]
          }`}
        >
          {threat.risk}
        </span>
        <span className="text-xs text-neutral-500 whitespace-nowrap hidden sm:inline">
          {threat.strideCategory}
        </span>
      </div>
    </div>
  );
}

function SeverityDonut({
  counts,
}: {
  counts: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
}) {
  const size = 112;
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  const segments: Array<{ count: number; color: string }> = [
    { count: counts.critical, color: "#DC2626" },
    { count: counts.high, color: "#C2410C" },
    { count: counts.medium, color: "#334155" },
    { count: counts.low, color: "#64748B" },
  ];

  let accumulatedFraction = 0;

  return (
    <div
      role="img"
      aria-label={`${counts.total} threats: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low`}
      className="relative inline-flex items-center justify-center w-[112px] h-[112px] shrink-0"
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="-rotate-90"
        aria-hidden="true"
      >
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="#F5F5F5"
          strokeWidth={strokeWidth}
        />
        {counts.total > 0 &&
          segments.map((seg, idx) => {
            if (seg.count <= 0) return null;
            const fraction = seg.count / counts.total;
            const dashLength = fraction * circumference;
            const dashOffset = -accumulatedFraction * circumference;
            accumulatedFraction += fraction;
            return (
              <circle
                key={idx}
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="none"
                stroke={seg.color}
                strokeWidth={strokeWidth}
                strokeDasharray={`${dashLength} ${circumference}`}
                strokeDashoffset={dashOffset}
              />
            );
          })}
      </svg>
      <div
        className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none"
        aria-hidden="true"
      >
        <span className="text-xl font-semibold tabular-nums text-neutral-900 leading-none">
          {counts.total}
        </span>
        <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-neutral-500 mt-1">
          TOTAL
        </span>
      </div>
    </div>
  );
}

function EmptyInventoryState() {
  return (
    <Card className="mt-6 p-8 sm:p-12 apple-card text-center items-center">
      <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl bg-neutral-100 mb-3">
        <Archive className="w-6 h-6 text-neutral-300" aria-hidden="true" />
      </div>
      <h2 className="text-title text-neutral-900">No threat models yet</h2>
      <p className="text-sm text-neutral-500 max-w-md mx-auto">
        Generate a threat model in Studio and it will appear here.
      </p>
      <div className="mt-2">
        <Button
          asChild
          className="rounded-full bg-brand-800 hover:bg-brand-700 text-white px-5"
        >
          <Link href="/">Go to Studio</Link>
        </Button>
      </div>
    </Card>
  );
}

function InventorySkeleton() {
  return (
    <div aria-busy="true" aria-label="Loading inventory">
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-2.5 sm:gap-3">
        {Array.from({ length: 6 }).map((_, idx) => (
          <div key={idx} className="p-4 apple-card space-y-2.5">
            <div className="h-3 w-20 rounded shimmer" />
            <div className="h-7 w-12 rounded shimmer" />
          </div>
        ))}
      </div>
      <div className="space-y-3 mt-6">
        {Array.from({ length: 3 }).map((_, idx) => (
          <div key={idx} className="p-5 apple-card flex items-center justify-between gap-4">
            <div className="space-y-2 flex-1">
              <div className="h-4 w-44 rounded shimmer" />
              <div className="h-3 w-64 rounded shimmer" />
            </div>
            <div className="h-6 w-28 rounded-full shimmer" />
          </div>
        ))}
      </div>
    </div>
  );
}
