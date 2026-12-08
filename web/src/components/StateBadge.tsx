import type { ProjectState } from "@/api/types"
import { cn } from "@/lib/utils"

export const stateLabels: Record<ProjectState, string> = {
  created: "作成済み",
  investigating: "調査中",
  awaiting_approval: "承認待ち",
  verifying: "検証中",
  reporting: "レポート待ち",
  done: "完了",
  failed: "失敗",
  cancelled: "取り消し済み",
}

const tones: Record<ProjectState, string> = {
  created: "bg-slate-100 text-slate-800",
  investigating: "bg-sky-100 text-sky-900",
  awaiting_approval: "bg-amber-100 text-amber-950",
  verifying: "bg-sky-100 text-sky-900",
  reporting: "bg-indigo-100 text-indigo-900",
  done: "bg-emerald-100 text-emerald-950",
  failed: "bg-red-100 text-red-950",
  cancelled: "bg-slate-100 text-slate-800",
}

export function StateBadge({ state }: { state: ProjectState }) {
  return (
    <span className={cn("inline-flex flex-wrap items-center gap-x-2 rounded-md px-2.5 py-1 text-xs font-medium", tones[state])}>
      {stateLabels[state]} <code>{state}</code>
    </span>
  )
}
