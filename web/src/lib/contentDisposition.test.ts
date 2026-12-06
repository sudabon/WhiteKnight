import { expect, it } from "vitest"
import { resolveReportFilename } from "@/lib/contentDisposition"

it("prefers RFC 5987 filename*=UTF-8'' over filename=", () => {
  const header = `attachment; filename="fallback.html"; filename*=UTF-8''%E3%83%AC%E3%83%9D%E3%83%BC%E3%83%88-1.html`
  expect(resolveReportFilename(header, "p-1", "html")).toBe("レポート-1.html")
})

it("strips path traversal segments like ../x.html", () => {
  expect(resolveReportFilename('attachment; filename="../x.html"', "p-1", "html")).toBe("x.html")
  expect(resolveReportFilename('attachment; filename="..\\..\\sub/y.md"', "p-1", "markdown")).toBe("y.md")
})

it("normalizes extension to match requested format and falls back when header is missing", () => {
  expect(resolveReportFilename('attachment; filename="report.txt"', "p-1", "json")).toBe("report.txt.json")
  expect(resolveReportFilename(null, "p-1", "markdown")).toBe("whiteknight-p-1-report.md")
  expect(resolveReportFilename('attachment; filename=".."', "p-1", "html")).toBe("whiteknight-p-1-report.html")
})
