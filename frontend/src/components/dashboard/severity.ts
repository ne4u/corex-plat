import { AlertTriangle, Info, LucideIcon, OctagonAlert, ShieldAlert } from 'lucide-react'
import type { Severity } from '../../lib/securityRisks'

/** How each severity looks. It always comes with its name, never as a colour alone. */
export const SEVERITY: Record<Severity, { icon: LucideIcon; badge: string; dot: string }> = {
  critical: { icon: OctagonAlert, badge: 'bg-red-600 text-white', dot: 'bg-red-600' },
  high: { icon: ShieldAlert, badge: 'bg-red-500/15 text-red-400', dot: 'bg-red-500/60' },
  medium: { icon: AlertTriangle, badge: 'bg-amber-500/15 text-amber-400', dot: 'bg-amber-500' },
  low: { icon: Info, badge: 'bg-blue-500/15 text-blue-400', dot: 'bg-blue-500' },
}
