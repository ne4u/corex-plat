import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import type { WafData } from '../../lib/waf'
import { Warning } from '../pageProtect/layout'

/** Policies can use the OWASP CRS before it is there. They find nothing then. */
export default function CrsMissing({ data: { crs, policies } }: { data: WafData }) {
  const { t } = useTranslation('pages')
  if (!crs || crs.files_present || !policies.some((p) => p.enabled && p.rule_set === 'crs')) return null
  return <Warning action={<Link to="/waf?tab=crs" className="text-primary hover:underline">{t('waf.openCrs')}</Link>}>{t('waf.problems.crsMissing')}</Warning>
}
