import { readdirSync, readFileSync } from "node:fs"
import { dirname, join, relative } from "node:path"
import { fileURLToPath } from "node:url"
import { expect, it } from "vitest"
import candidatesFixture from "@/api/__fixtures__/candidates.json"
import type { CandidateItem } from "@/api/types"
import {
  buildCandidateApproval,
  buildClassApproval,
  buildDestructiveApproval,
} from "@/domain/approval"

const confirmKey = ["confirm", "destructive"].join("_")
const safeCandidate = candidatesFixture.candidates[0] as CandidateItem
const destructiveCandidate = candidatesFixture.candidates[1] as CandidateItem

function collectSourceFiles(dir: string): string[] {
  const results: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === "__lint_fixtures__") continue
      results.push(...collectSourceFiles(fullPath))
    } else if (/\.(ts|tsx)$/.test(entry.name)) {
      results.push(fullPath)
    }
  }
  return results
}

it("builds class approval payload", () => {
  expect(buildClassApproval(["bola", "sqli", "bola"])).toEqual({ classes: ["bola", "sqli"] })
})

it("attaches plan_hash to every candidate and rejects destructive candidates", () => {
  const payload = buildCandidateApproval([
    { candidate: safeCandidate, shownPlanHash: safeCandidate.plan!.plan_hash },
  ])
  expect(payload).toEqual({
    candidates: [
      { id: "c-1", plan_hash: safeCandidate.plan!.plan_hash },
    ],
  })
  expect(JSON.stringify(payload)).not.toContain(confirmKey)

  expect(() =>
    buildCandidateApproval([
      { candidate: destructiveCandidate, shownPlanHash: destructiveCandidate.plan!.plan_hash },
    ]),
  ).toThrow(/Destructive candidate/)
})

it("builds a single-candidate destructive approval payload", () => {
  const payload = buildDestructiveApproval(destructiveCandidate, destructiveCandidate.plan!.plan_hash)
  expect(payload.candidates).toHaveLength(1)
  expect(payload.candidates[0]).toEqual({
    id: "c-2",
    plan_hash: destructiveCandidate.plan!.plan_hash,
    [confirmKey]: true,
  })
})

it("ensures the destructive confirmation flag literal exists only in src/domain/approval.ts", () => {
  const domainDir = dirname(fileURLToPath(import.meta.url))
  const srcDir = dirname(domainDir)
  const files = collectSourceFiles(srcDir)
  const matches = files
    .filter((file) => readFileSync(file, "utf8").includes(confirmKey))
    .map((file) => relative(srcDir, file).replace(/\\/g, "/"))

  expect(matches).toEqual(["domain/approval.ts"])
})
