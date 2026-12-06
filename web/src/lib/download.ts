export function saveBlob(data: BlobPart, filename: string): void {
  const blob = new Blob([data], { type: "application/octet-stream" })
  const objectUrl = URL.createObjectURL(blob)
  try {
    const link = document.createElement("a")
    link.href = objectUrl
    link.download = filename
    link.rel = "noopener"
    link.click()
  } finally {
    URL.revokeObjectURL(objectUrl)
  }
}
