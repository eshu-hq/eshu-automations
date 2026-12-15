// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

export interface BulletinItem {
  id: string;
  title: string;
  link?: string;
  published_at?: string;
  description?: string;
  cves: string[];
}

const CVE_REGEX = /\bCVE-\d{4}-\d{4,}\b/gi;

export function extractCveIds(text: string): string[] {
  const seen = new Set<string>();
  const matches = text.match(CVE_REGEX);
  if (!matches) return [];
  for (const m of matches) {
    seen.add(m.toUpperCase());
  }
  return Array.from(seen).sort();
}

function decodeXmlEntities(input: string): string {
  return input
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, n) => String.fromCharCode(Number(n)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function extractTag(block: string, tagName: string): string | undefined {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tagName}>`, "i");
  const m = block.match(re);
  if (!m) return undefined;
  const cleaned = decodeXmlEntities(m[1]);
  return cleaned || undefined;
}

function extractAtomLink(block: string): string | undefined {
  const hrefMatch = block.match(/<link\b[^>]*\bhref=["']([^"']+)["'][^>]*\/?>/i);
  if (hrefMatch?.[1]) return hrefMatch[1].trim();
  return extractTag(block, "link");
}

/**
 * Parses an RSS 2.0, Atom, or CISA KEV JSON feed into normalized BulletinItem records.
 */
export function parseBulletinFeed(rawText: string): BulletinItem[] {
  const trimmed = rawText.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const vulns = Array.isArray(parsed)
        ? parsed
        : parsed &&
            typeof parsed === "object" &&
            Array.isArray((parsed as Record<string, unknown>).vulnerabilities)
          ? ((parsed as Record<string, unknown>).vulnerabilities as unknown[])
          : [];
      const items: BulletinItem[] = [];
      for (const entry of vulns) {
        if (!entry || typeof entry !== "object") continue;
        const rec = entry as Record<string, unknown>;
        const cve = typeof rec.cveID === "string" ? rec.cveID.toUpperCase() : "";
        const title =
          typeof rec.vulnerabilityName === "string"
            ? `${cve ? `${cve}: ` : ""}${rec.vulnerabilityName}`
            : cve || "Advisory";
        const desc = typeof rec.shortDescription === "string" ? rec.shortDescription : undefined;
        const cves = extractCveIds(`${cve} ${title} ${desc ?? ""}`);
        const id = cve || title;
        items.push({
          id,
          title,
          link: cve ? `https://nvd.nist.gov/vuln/detail/${cve}` : undefined,
          published_at: typeof rec.dateAdded === "string" ? rec.dateAdded : undefined,
          description: desc,
          cves,
        });
      }
      return items;
    } catch {
      return [];
    }
  }

  const rssItems = trimmed.match(/<item\b[\s\S]*?<\/item>/gi) ?? [];
  const atomEntries =
    rssItems.length === 0 ? (trimmed.match(/<entry\b[\s\S]*?<\/entry>/gi) ?? []) : [];
  const blocks = rssItems.length > 0 ? rssItems : atomEntries;
  const isAtom = rssItems.length === 0 && atomEntries.length > 0;

  const out: BulletinItem[] = [];
  for (const block of blocks) {
    const title = extractTag(block, "title") ?? "Untitled Bulletin";
    const link = isAtom ? extractAtomLink(block) : extractTag(block, "link");
    const guid = extractTag(block, "guid") ?? extractTag(block, "id");
    const pubDate =
      extractTag(block, "pubDate") ?? extractTag(block, "updated") ?? extractTag(block, "published");
    const description =
      extractTag(block, "description") ??
      extractTag(block, "summary") ??
      extractTag(block, "content");
    const cves = extractCveIds(`${title}\n${description ?? ""}\n${link ?? ""}`);
    const id = (guid ?? link ?? title).trim();
    out.push({
      id,
      title,
      link,
      published_at: pubDate,
      description,
      cves,
    });
  }
  return out;
}
