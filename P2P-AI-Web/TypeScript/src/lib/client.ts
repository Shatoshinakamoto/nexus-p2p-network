"use client";
// Browser-side API helper. SECURITY: sends the CSRF token (double-submit header) on every mutating call;
// the server also verifies Origin and the session-bound token (CWE-352).
import { useEffect, useState, useCallback } from "react";
import type { LimitsView } from "./types";

export type Me = { user: { id: string; email: string; name: string; role: "admin" | "user" }; csrf: string; limits: LimitsView; mfa: { enabled: boolean; required: boolean } };

let csrf = "";
export const setCsrf = (t: string) => { csrf = t; };

export class ApiFail extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export async function api<T = unknown>(path: string, init: { method?: string; body?: unknown; signal?: AbortSignal } = {}): Promise<T> {
  const method = init.method ?? "GET";
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    signal: init.signal,
    headers: { ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}), ...(method !== "GET" ? { "x-csrf-token": csrf } : {}) },
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = (data as { error?: { message?: string } }).error;
    throw new ApiFail(res.status, err?.message ?? res.statusText);
  }
  return data as T;
}

/**
 * Sends a file as raw bytes (PUT) with the CSRF token and returns the JSON answer.
 * @param path same-origin API path; @param file the chosen file. The browser streams it from disk.
 * @throws ApiFail with the server's message.
 */
export async function putFile<T = unknown>(path: string, file: Blob): Promise<T> {
  const res = await fetch(path, { method: "PUT", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream", "x-csrf-token": csrf }, body: file });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiFail(res.status, (data as { error?: { message?: string } }).error?.message ?? res.statusText);
  return data as T;
}

/** Load a GET endpoint and expose reload. */
export function useApi<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const reload = useCallback(async () => {
    if (!path) return;
    try { setData(await api<T>(path)); setError(""); } catch (e) { setError(e instanceof Error ? e.message : "Failed to load"); }
  }, [path]);
  useEffect(() => { void reload(); }, [reload]);
  return { data, error, reload };
}

export const fmt = (n: number) => new Intl.NumberFormat("en-US").format(Math.round(n));
export const fmtBytes = (n: number) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n > 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
