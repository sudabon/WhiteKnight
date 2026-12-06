import type { CandidateItem } from "@/api/types"

export type ClassApprovalRequest = {
  classes: string[]
}

export type CandidateApprovalItem = {
  id: string
  plan_hash: string
}

export type CandidateApprovalRequest = {
  candidates: CandidateApprovalItem[]
}

export type DestructiveApprovalRequest = {
  candidates: [
    {
      id: string
      plan_hash: string
      confirm_destructive: true
    },
  ]
}

export function buildClassApproval(classes: string[]): ClassApprovalRequest {
  const unique = [...new Set(classes.map((c) => c.trim()).filter((c) => c.length > 0))]
  if (unique.length === 0) {
    throw new Error("At least one class is required for class approval.")
  }
  return { classes: unique }
}

export function buildCandidateApproval(
  items: { candidate: CandidateItem; shownPlanHash: string }[],
): CandidateApprovalRequest {
  if (items.length === 0) {
    throw new Error("At least one candidate is required for candidate approval.")
  }
  const candidates: CandidateApprovalItem[] = items.map(({ candidate, shownPlanHash }) => {
    if (candidate.destructive) {
      throw new Error(`Destructive candidate "${candidate.id}" cannot be approved via standard candidate approval.`)
    }
    if (!candidate.approvable || !shownPlanHash) {
      throw new Error(`Candidate "${candidate.id}" is missing an approvable plan hash.`)
    }
    return {
      id: candidate.id,
      plan_hash: shownPlanHash,
    }
  })
  return { candidates }
}

export function buildDestructiveApproval(
  candidate: CandidateItem,
  shownPlanHash: string,
): DestructiveApprovalRequest {
  if (!candidate.destructive) {
    throw new Error(`Candidate "${candidate.id}" is not destructive.`)
  }
  if (!candidate.approvable || !shownPlanHash) {
    throw new Error(`Destructive candidate "${candidate.id}" is missing an approvable plan hash.`)
  }
  return {
    candidates: [
      {
        id: candidate.id,
        plan_hash: shownPlanHash,
        confirm_destructive: true,
      },
    ],
  }
}
