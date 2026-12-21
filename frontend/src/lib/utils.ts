import { CSSProperties } from 'react'

/**
 * Utility function to merge class names
 */
export function cn(...classes: (string | undefined | null | false)[]): string {
  return classes.filter(Boolean).join(' ')
}

/**
 * Shared Recharts tooltip styling, themed via the runtime CSS variables.
 * The background is fully opaque so the legend and grid lines beneath
 * the popup never bleed through and hurt readability.
 */
export const chartTooltipContentStyle: CSSProperties = {
  backgroundColor: 'rgb(var(--color-bg-secondary))',
  border: '1px solid rgb(var(--color-border-default))',
  borderRadius: '8px',
  color: 'rgb(var(--color-text-primary))',
}

export const chartTooltipLabelStyle: CSSProperties = {
  color: 'rgb(var(--color-text-secondary))',
}
