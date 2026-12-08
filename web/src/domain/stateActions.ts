import type { ProjectState } from "@/api/types"

export type StateActions = {
  startInvestigate: boolean
  mutateAuthContexts: boolean
  approve: boolean
  startVerify: boolean
  generateReport: boolean
  downloadReport: boolean
  cancel: boolean
  viewCandidates: boolean
  viewFindings: boolean
  viewAlways: boolean
}

export function getStateActions(state: ProjectState, approvedCandidateCount = 0): StateActions {
  return {
    startInvestigate: state === "created",
    mutateAuthContexts: state === "created" || state === "awaiting_approval",
    approve: state === "awaiting_approval",
    startVerify: state === "awaiting_approval" && approvedCandidateCount >= 1,
    generateReport: state === "reporting" || state === "done",
    downloadReport: state === "done",
    cancel:
      state === "created" ||
      state === "investigating" ||
      state === "awaiting_approval" ||
      state === "verifying" ||
      state === "reporting",
    viewCandidates: state !== "created" && state !== "investigating",
    viewFindings: state === "reporting" || state === "done",
    viewAlways: true,
  }
}

export function canPollVerifyProgress(state: ProjectState): boolean {
  return state === "verifying"
}
