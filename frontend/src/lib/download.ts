/** Saves the file that a request answers with. */
export async function downloadFile(request: () => Promise<{ data: Blob }>, name: string) {
  let data: Blob
  try {
    data = (await request()).data
  } catch (err) {
    // Asked for as a file, the reason for a failure comes as one too.
    const response = (err as { response?: { data?: unknown } }).response
    if (response?.data instanceof Blob) response.data = await response.data.text().then(JSON.parse).catch(() => null)
    throw err
  }
  const url = URL.createObjectURL(new Blob([data]))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  link.click()
  URL.revokeObjectURL(url)
}

/** For the name of a file: 20260131T0915. */
export const fileTime = () => new Date().toISOString().replace(/[:.-]/g, '').slice(0, 13)
