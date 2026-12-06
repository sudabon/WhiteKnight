import type { ReportFormat } from "@/api/types"

const formatExtension: Record<ReportFormat, string> = {
  json: "json",
  markdown: "md",
  html: "html",
}

function sanitizeFilename(raw: string): string {
  const withoutControls = raw
    .split("")
    .filter((ch) => {
      const code = ch.charCodeAt(0)
      return code >= 0x20 && code !== 0x7f
    })
    .join("")
    .trim()
  const segments = withoutControls.split(/[/\\]+/).filter((seg) => seg !== "" && seg !== "." && seg !== "..")
  const base = segments.length > 0 ? segments[segments.length - 1] : ""
  return base.replace(/^\.+/, "").trim()
}

function fallbackFilename(projectId: string, format: ReportFormat): string {
  const safeId = sanitizeFilename(projectId).replace(/[^A-Za-z0-9._-]/g, "_") || "project"
  return `whiteknight-${safeId}-report.${formatExtension[format]}`
}

function extractDispositionFilename(header: string | null): string | null {
  if (!header) return null

  const extMatch = /;\s*filename\*\s*=\s*(?:UTF-8|utf-8)'[^']*'([^;\r\n]+)/i.exec(header)
  if (extMatch) {
    const encoded = extMatch[1].trim().replace(/^"|"$/g, "")
    try {
      return decodeURIComponent(encoded)
    } catch {
      return encoded
    }
  }

  const quotedMatch = /;\s*filename\s*=\s*"((?:\\.|[^"\\])*)"/i.exec(header)
  if (quotedMatch) {
    return quotedMatch[1].replace(/\\(.)/g, "$1")
  }

  const bareMatch = /;\s*filename\s*=\s*([^;\r\n]+)/i.exec(header)
  if (bareMatch) {
    return bareMatch[1].trim()
  }

  return null
}

export function resolveReportFilename(
  contentDisposition: string | null,
  projectId: string,
  format: ReportFormat,
): string {
  const ext = formatExtension[format]
  const raw = extractDispositionFilename(contentDisposition)
  if (!raw) return fallbackFilename(projectId, format)
  const clean = sanitizeFilename(raw)
  if (!clean) return fallbackFilename(projectId, format)
  if (clean.toLowerCase().endsWith(`.${ext}`)) return clean
  return `${clean}.${ext}`
}
