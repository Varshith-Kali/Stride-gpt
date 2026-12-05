"use client";

import { useState, useEffect, useRef, useCallback } from "react";
import { motion } from "framer-motion";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Settings,
  Zap,
  Check,
  RotateCcw,
  LayoutGrid,
  Archive,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { BrandMark } from "@/components/brand-mark";
import { ThreatModelStudio } from "@/components/threat-model-studio";
import { ApiConfigDialog } from "@/components/api-config-dialog";
import { useLLMConfig } from "@/hooks/use-llm-config";
import { PROVIDER_MODELS } from "@/lib/llm-config";
import { inventoryStore } from "@/lib/inventory";

let _pendingStudioReset = false;

export function requestPendingStudioReset() {
  _pendingStudioReset = true;
}

export default function Page() {
  const { config, envConfigured, save } = useLLMConfig();
  const [configOpen, setConfigOpen] = useState(false);

  const resetRef = useRef<(() => void) | null>(null);

  const handleReset = useCallback((fn: () => void) => {
    resetRef.current = fn;
    if (_pendingStudioReset) {
      _pendingStudioReset = false;
      fn();
    }
  }, []);

  const triggerReset = useCallback(() => {
    resetRef.current?.();
  }, []);

  return (
    <main className="min-h-screen flex flex-col bg-background">
      <NavBar
        envConfigured={envConfigured}
        configured={!!config}
        providerLabel={config ? formatProviderLabel(config.provider, config.model) : null}
        onOpenConfig={() => {
          if (!envConfigured) setConfigOpen(true);
        }}
        onNewAnalysis={triggerReset}
      />
      <CompactHero />
      <ThreatModelStudio
        config={config}
        envConfigured={envConfigured}
        onOpenConfig={() => {
          if (!envConfigured) setConfigOpen(true);
        }}
        onReset={handleReset}
      />
      <Footer />
      {!envConfigured && (
        <ApiConfigDialog
          open={configOpen}
          onOpenChange={setConfigOpen}
          current={config}
          onSave={save}
        />
      )}
    </main>
  );
}

export function formatProviderLabel(_provider: string, model: string): string {
  const found = PROVIDER_MODELS.openai.find((m) => m.id === model);
  return found ? `OpenAI \u00b7 ${found.label}` : "OpenAI";
}

export function NavBar({
  envConfigured,
  configured,
  providerLabel,
  onOpenConfig,
  onNewAnalysis,
}: {
  envConfigured: boolean;
  configured: boolean;
  providerLabel: string | null;
  onOpenConfig: () => void;
  onNewAnalysis?: () => void;
}) {
  const pathname = usePathname() ?? "/";
  const router = useRouter();
  const [scrolled, setScrolled] = useState(false);
  const [justReset, setJustReset] = useState(false);
  const [inventoryCount, setInventoryCount] = useState(0);
  const flashTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  useEffect(() => {
    return () => {
      if (flashTimer.current) clearTimeout(flashTimer.current);
    };
  }, []);

  useEffect(() => {
    let mounted = true;
    const syncCount = () => {
      inventoryStore
        .list()
        .then((items) => {
          if (mounted) setInventoryCount(items.length);
        })
        .catch(() => undefined);
    };
    syncCount();
    const unsubscribe = inventoryStore.subscribe(syncCount);
    return () => {
      mounted = false;
      unsubscribe();
    };
  }, []);

  const handleNewAnalysis = () => {
    if (pathname !== "/") {
      requestPendingStudioReset();
      router.push("/");
      return;
    }
    onNewAnalysis?.();
    setJustReset(true);
    if (flashTimer.current) clearTimeout(flashTimer.current);
    flashTimer.current = setTimeout(() => setJustReset(false), 1800);
  };

  const isStudio = pathname === "/";
  const isInventory = pathname.startsWith("/inventory");

  return (
    <header
      className={`sticky top-0 z-50 navbar-solid transition-shadow${
        scrolled ? " shadow-sm" : ""
      }`}
    >
      <div className="mx-auto max-w-7xl px-3 sm:px-6 lg:px-8 h-14 flex items-center justify-between gap-2 min-w-0">
        <Link href="/" className="flex items-center gap-3 shrink-0 min-w-0 group">
          <span className="flex items-center gap-2.5">
            <span
              className="w-8 h-8 rounded-[10px] brand-tile border border-gold-300/30 shadow-[0_2px_8px_-2px_rgba(90,18,22,0.45)] flex items-center justify-center shrink-0 transition-transform group-hover:scale-[1.03]"
              aria-hidden="true"
            >
              <BrandMark className="w-[19px] h-[19px]" variant="brand" />
            </span>
            <span className="font-display text-[23px] sm:text-[26px] leading-none tracking-[-0.035em] whitespace-nowrap">
              <span className="font-bold text-neutral-900">Threat</span>{" "}
              <span className="font-semibold text-brand-800 transition-colors group-hover:text-brand-700">
                Lens
              </span>
            </span>
          </span>
          <span className="hidden md:inline-block h-4 w-px bg-gold-500/60" aria-hidden="true" />
          <span className="hidden md:inline text-[10px] tracking-[0.04em] text-neutral-500 font-normal whitespace-nowrap self-end pb-0.5">
            Threat Modeling tool
          </span>
        </Link>

        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <nav
            aria-label="Primary navigation"
            className="inline-flex items-center gap-0.5 h-9 px-1 rounded-full border border-neutral-200/90 bg-white/90"
          >
            <Link
              href="/"
              aria-current={isStudio ? "page" : undefined}
              aria-label="Studio"
              className={`relative inline-flex items-center justify-center gap-1.5 h-7 px-2.5 sm:px-3 rounded-full text-xs font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45 ${
                isStudio
                  ? "text-brand-800 font-semibold"
                  : "text-neutral-600 hover:text-brand-800"
              }`}
            >
              <LayoutGrid className="w-3.5 h-3.5 sm:hidden shrink-0" />
              <span className="hidden sm:inline">Studio</span>
              {isStudio && (
                <span
                  aria-hidden="true"
                  className="pointer-events-none absolute bottom-0.5 left-1/2 -translate-x-1/2 w-[60%] h-[2px] rounded-full bg-gold-500"
                />
              )}
            </Link>

            <Link
              href="/inventory"
              aria-current={isInventory ? "page" : undefined}
              aria-label="Inventory"
              className={`relative inline-flex items-center justify-center gap-1.5 h-7 px-2.5 sm:px-3 rounded-full text-xs font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-800/45 ${
                isInventory
                  ? "text-brand-800 font-semibold"
                  : "text-neutral-600 hover:text-brand-800"
              }`}
            >
              <Archive className="w-3.5 h-3.5 sm:hidden shrink-0" />
              <span className="hidden sm:inline">Inventory</span>
              {inventoryCount > 0 && (
                <span className="inline-flex items-center justify-center rounded-full bg-neutral-100 text-neutral-700 text-[11px] font-medium tabular-nums px-1.5 min-w-[18px] h-[18px]">
                  {inventoryCount}
                </span>
              )}
              {isInventory && (
                <span
                  aria-hidden="true"
                  className="pointer-events-none absolute bottom-0.5 left-1/2 -translate-x-1/2 w-[60%] h-[2px] rounded-full bg-gold-500"
                />
              )}
            </Link>
          </nav>

          {envConfigured ? (
            <div
              className="inline-flex items-center gap-1.5 h-9 px-2.5 sm:px-3 rounded-full text-xs font-medium border border-neutral-300 text-neutral-700 whitespace-nowrap shrink-0"
              title="Connected"
            >
              <Check className="w-3 h-3 text-gold-600 shrink-0" />
              <span>Connected</span>
            </div>
          ) : (
            <button
              onClick={onOpenConfig}
              className={`inline-flex items-center gap-1.5 h-9 px-2.5 sm:px-3 rounded-full text-xs font-medium transition-all border whitespace-nowrap shrink-0 ${
                configured
                  ? "border-neutral-300 text-neutral-700 hover:bg-neutral-100"
                  : "border-gold-500/50 bg-gold-100 text-[#6B4E1F] hover:bg-[#EFE2CA]"
              }`}
              title={providerLabel ?? "Configure LLM provider"}
            >
              {configured ? (
                <>
                  <Check className="w-3 h-3 text-gold-600 shrink-0" />
                  <span className="hidden sm:inline">{providerLabel}</span>
                  <span className="sm:hidden">LLM Ready</span>
                  <Settings className="w-3 h-3 sm:hidden shrink-0" />
                </>
              ) : (
                <>
                  <Zap className="w-3 h-3 text-gold-600 shrink-0" />
                  <span className="hidden min-[380px]:inline">Configure LLM</span>
                  <span className="min-[380px]:hidden">LLM Key</span>
                </>
              )}
            </button>
          )}

          <Button
            size="sm"
            onClick={handleNewAnalysis}
            className={`rounded-full h-9 px-3 sm:px-4 text-xs sm:text-sm whitespace-nowrap shrink-0 transition-all duration-300 ${
              justReset
                ? "bg-green-700 hover:bg-green-700 text-white"
                : "bg-neutral-900 hover:bg-neutral-800 text-white"
            }`}
            title="Clear all analysis data and start fresh (API key is preserved)"
          >
            {justReset ? (
              <>
                <Check className="w-3.5 h-3.5 shrink-0" />
                <span>Cleared</span>
              </>
            ) : (
              <>
                <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                <span className="hidden min-[420px]:inline">New Analysis</span>
                <span className="min-[420px]:hidden">New</span>
              </>
            )}
          </Button>
        </div>
      </div>
    </header>
  );
}

function CompactHero() {
  return (
    <section className="relative pt-4 pb-2 sm:pt-6 sm:pb-3 overflow-hidden">
      <div className="absolute inset-0 hero-glow pointer-events-none" aria-hidden />
      <div className="absolute inset-0 grain-overlay opacity-60" aria-hidden />
      <div
        className="absolute inset-0"
        style={{
          backgroundImage:
            "linear-gradient(to right, rgba(122, 28, 33, 0.045) 1px, transparent 1px), linear-gradient(to bottom, rgba(122, 28, 33, 0.045) 1px, transparent 1px)",
          backgroundSize: "64px 64px",
        }}
        aria-hidden
      />

      <div className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-3xl text-center">
          <motion.h1
            initial={false}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6 }}
            className="text-2xl sm:text-3xl md:text-4xl font-semibold tracking-tight text-neutral-900 leading-tight text-balance"
          >
            Threat model
            <br />
            <span className="text-neutral-500">in minutes, not weeks.</span>
          </motion.h1>
        </div>
      </div>
    </section>
  );
}

export function Footer() {
  return (
    <footer className="mt-auto border-t border-gold-500/40 bg-brand-900 bg-[radial-gradient(ellipse_at_20%_0%,rgba(226,197,140,0.08),transparent_55%)]">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
        <div className="flex flex-col sm:flex-row items-center justify-between gap-3 sm:gap-4 text-xs text-white/60 text-center sm:text-left">
          <div className="flex items-center justify-center sm:justify-start gap-2.5 flex-wrap">
            <span
              className="w-6 h-6 rounded-[7px] brand-tile border border-gold-300/30 flex items-center justify-center shrink-0"
              aria-hidden="true"
            >
              <BrandMark className="w-3.5 h-3.5" variant="brand" />
            </span>
            <span className="font-display text-sm tracking-[-0.025em] whitespace-nowrap">
              <span className="font-semibold text-white/90">Threat</span>{" "}
              <span className="font-medium text-gold-300">Lens</span>
            </span>
            <span className="text-white/60">AI-powered threat modeling</span>
          </div>
          <span className="text-white/60 whitespace-nowrap">
            &copy; {new Date().getFullYear()} IDFC FIRST Bank. Internal use only.
          </span>
        </div>
      </div>
    </footer>
  );
}
