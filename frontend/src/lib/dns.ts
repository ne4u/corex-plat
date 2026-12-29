/** The same rule as `_domain_name` of the API. */
const DOMAIN_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/

export const cleanName = (name: string) => name.trim().replace(/\.$/, '').toLowerCase()

export const isDomainName = (name: string) => name.length <= 253 && DOMAIN_NAME.test(name)

/** Names separated by lines, spaces or commas, each one once. */
export const parseNames = (text: string) => [...new Set(text.split(/[\s,;]+/).map(cleanName).filter(Boolean))]
