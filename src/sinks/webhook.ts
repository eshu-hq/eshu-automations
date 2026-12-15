// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

/**
 * Generic JSON HTTP webhook sink for integrating Eshu automations with any
 * downstream receiver (n8n, Zapier, Make, Microsoft Teams Workflows, PagerDuty
 * custom webhooks, internal services, etc.).
 */
export async function postJsonWebhook(
  webhookUrl: string,
  payload: unknown,
  options?: {
    bearerToken?: string;
    headers?: Record<string, string>;
    allowInsecureHttp?: boolean;
    fetchFn?: typeof fetch;
    timeoutMs?: number;
  },
): Promise<void> {
  const trimmed = webhookUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new Error("Invalid webhook URL (expected http:// or https://)");
  }
  if (
    options?.bearerToken &&
    !/^https:\/\//i.test(trimmed) &&
    !options.allowInsecureHttp
  ) {
    throw new Error(
      "Refusing to send Bearer token over plaintext http:// webhook URL (use https://)",
    );
  }
  const fetchFn = options?.fetchFn ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 10_000;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options?.headers ?? {}),
  };
  if (options?.bearerToken) {
    headers["Authorization"] = `Bearer ${options.bearerToken.trim()}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(trimmed, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    if (!res.ok) {
      const body = typeof res.text === "function" ? await res.text() : "";
      throw new Error(
        `Webhook ${trimmed} returned HTTP ${res.status}${body ? `: ${body.slice(0, 200)}` : ""}`,
      );
    }
  } finally {
    clearTimeout(timer);
  }
}
