import { KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Country, ListKind } from '../../lib/securityLists'
import MultiValueInput from '../MultiValueInput'

interface Props {
  kind: ListKind
  id: string
  /** Text for `parseEntries`. */
  value: string
  onChange: (value: string) => void
  /** Rows of the field while there is little in it. */
  rows: number
  countries: Country[]
  /** Country codes that are on the list already. */
  present?: string[]
  /** Enter adds the entries, instead of starting a new line. */
  onEnter?: () => void
}

const EXAMPLES: Record<Exclude<ListKind, 'geo'>, string> = {
  network: '192.0.2.10, 198.51.100.0/24',
  asn: 'AS64500, AS64501',
  ja4: 't13d1516h2_8daaf6152771_b186095e22b6',
  pattern: '^/wp-(admin|login)',
}

/** One field for one entry or many. */
export default function EntriesInput({ kind, id, value, onChange, rows, countries, present = [], onEnter }: Props) {
  const { t } = useTranslation('pages')

  if (kind === 'geo') {
    return (
      <MultiValueInput
        id={id}
        value={value}
        onChange={onChange}
        options={countries.filter((c) => !present.includes(c.code)).map((c) => ({ value: c.code, label: c.name, hint: c.code }))}
        allowCustom={false}
        onEnter={onEnter}
        placeholder={t('securityLists.entryModal.searchCountry')}
      />
    )
  }

  const onKeyDown = (e: KeyboardEvent) => {
    if (!onEnter || e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return
    e.preventDefault()
    onEnter()
  }

  return (
    <textarea
      id={id}
      className="input block font-mono"
      rows={Math.min(10, Math.max(rows, value.split('\n').length))}
      placeholder={EXAMPLES[kind]}
      autoComplete="off"
      spellCheck={false}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      onKeyDown={onKeyDown}
    />
  )
}
