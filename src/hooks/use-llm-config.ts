"use client";

import { useCallback, useEffect, useState } from "react";
import { type LlmConfig, type Provider, DEFAULT_MODEL } from "@/lib/llm-config";

let _sessionConfig: LlmConfig | null = null;
let _envConfigured = false;
let _envFetchPromise: Promise<void> | null = null;
const _listeners = new Set<() => void>();

function notifyAll() {
  for (const l of _listeners) l();
}

function fetchEnvConfigStatus() {
  if (typeof window === "undefined") return;
  if (_envFetchPromise) return;
  _envFetchPromise = fetch("/api/config-status", {
    method: "GET",
    cache: "no-store",
  })
    .then(async (res) => {
      if (!res.ok) return;
      const data = (await res.json()) as { envConfigured?: unknown };
      const next = data?.envConfigured === true;
      if (_envConfigured !== next) {
        _envConfigured = next;
        notifyAll();
      }
    })
    .catch(() => undefined)
    .finally(() => {
      _envFetchPromise = null;
    });
}

export function useLLMConfig() {
  const [, forceRender] = useState(0);

  useEffect(() => {
    const listener = () => forceRender((n) => n + 1);
    _listeners.add(listener);
    fetchEnvConfigStatus();
    return () => {
      _listeners.delete(listener);
    };
  }, []);

  const config = _sessionConfig;
  const envConfigured = _envConfigured;

  const save = useCallback(
    (provider: Provider, apiKey: string, model?: string) => {
      const m = model ?? DEFAULT_MODEL[provider];
      const next: LlmConfig = { provider, apiKey: apiKey.trim(), model: m };
      _sessionConfig = next;
      notifyAll();
      return next;
    },
    []
  );

  const clear = useCallback(() => {
    _sessionConfig = null;
    notifyAll();
  }, []);

  return { config, envConfigured, save, clear };
}
