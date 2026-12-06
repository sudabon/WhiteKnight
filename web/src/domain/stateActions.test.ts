import { describe, expect, it } from "vitest"
import type { ProjectState } from "@/api/types"
import { getStateActions } from "@/domain/stateActions"
import type { StateActions } from "@/domain/stateActions"

const expectedWithApproved: Record<ProjectState, StateActions> = {
  created: {
    startInvestigate: true,
    mutateAuthContexts: true,
    approve: false,
    startVerify: false,
    generateReport: false,
    downloadReport: false,
    cancel: true,
    viewCandidates: false,
    viewFindings: false,
    viewAlways: true,
  },
  investigating: {
    startInvestigate: false,
    mutateAuthContexts: false,
    approve: false,
    startVerify: false,
    generateReport: false,
    downloadReport: false,
    cancel: true,
    viewCandidates: false,
    viewFindings: false,
    viewAlways: true,
  },
  awaiting_approval: {
    startInvestigate: false,
    mutateAuthContexts: true,
    approve: true,
    startVerify: true,
    generateReport: false,
    downloadReport: false,
    cancel: true,
    viewCandidates: true,
    viewFindings: false,
    viewAlways: true,
  },
  verifying: {
    startInvestigate: false,
    mutateAuthContexts: false,
    approve: false,
    startVerify: false,
    generateReport: false,
    downloadReport: false,
    cancel: true,
    viewCandidates: true,
    viewFindings: false,
    viewAlways: true,
  },
  reporting: {
    startInvestigate: false,
    mutateAuthContexts: false,
    approve: false,
    startVerify: false,
    generateReport: true,
    downloadReport: false,
    cancel: true,
    viewCandidates: true,
    viewFindings: true,
    viewAlways: true,
  },
  done: {
    startInvestigate: false,
    mutateAuthContexts: false,
    approve: false,
    startVerify: false,
    generateReport: true,
    downloadReport: true,
    cancel: false,
    viewCandidates: true,
    viewFindings: true,
    viewAlways: true,
  },
  failed: {
    startInvestigate: false,
    mutateAuthContexts: false,
    approve: false,
    startVerify: false,
    generateReport: false,
    downloadReport: false,
    cancel: false,
    viewCandidates: true,
    viewFindings: false,
    viewAlways: true,
  },
  cancelled: {
    startInvestigate: false,
    mutateAuthContexts: false,
    approve: false,
    startVerify: false,
    generateReport: false,
    downloadReport: false,
    cancel: false,
    viewCandidates: true,
    viewFindings: false,
    viewAlways: true,
  },
}

describe("getStateActions", () => {
  it.each(Object.entries(expectedWithApproved) as [ProjectState, StateActions][])(
    "matches spec table for state %s when approvedCandidateCount >= 1",
    (state, expected) => {
      expect(getStateActions(state, 1)).toEqual(expected)
    },
  )

  it("enables startVerify only when state is awaiting_approval and approvedCandidateCount >= 1", () => {
    expect(getStateActions("awaiting_approval", 0).startVerify).toBe(false)
    expect(getStateActions("awaiting_approval", 1).startVerify).toBe(true)
    expect(getStateActions("created", 2).startVerify).toBe(false)
    expect(getStateActions("verifying", 2).startVerify).toBe(false)
  })
})
