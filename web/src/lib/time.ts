const localDateTime = new Intl.DateTimeFormat("ja-JP", {
  year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit",
  timeZoneName: "longOffset", hourCycle: "h23",
})

export function formatTime(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return localDateTime.format(date).replace("GMT", "UTC")
}

export function localTimeToUTC(value: string) {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return undefined
  return date.toISOString().replace(/\.000Z$/, "Z")
}
