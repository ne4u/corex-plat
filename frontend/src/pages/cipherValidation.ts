const CIPHER_LIST_RE = /^[A-Za-z0-9:+,!@._-]+$/

export const isValidCipherList = (value: string): boolean => {
  if (!value) return true
  if (value.length > 4096 || !CIPHER_LIST_RE.test(value)) return false
  return value.split(':').every((token) => token.length > 0 && !token.replace(/^[!+-]+/, '').startsWith('TLS_'))
}
