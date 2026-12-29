import { useTranslation } from 'react-i18next'
import useSettingsForm from '../../hooks/useSettingsForm'
import { notifyConfigChanged } from '../../lib/configStatus'
import { edge } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import OptionsEditor, { CorexOption } from '../OptionsEditor'
import { TabHeader } from '../pageProtect/layout'

const load = async () => ({ options: ((await edge.globalOptions()).data ?? []) as CorexOption[] })
const save = async ({ options }: { options: CorexOption[] }) => {
  await edge.updateGlobalOptions(options.map((option) => ({ ...option })))
  void notifyConfigChanged()
}

/** Directives for the whole http block, for what has no setting of its own. */
export default function DirectivesTab() {
  const { t } = useTranslation('pages')
  const { values, set, submit, load: state, bar } = useSettingsForm(load, save)
  return (
    <form onSubmit={submit} className="space-y-4">
      <TabHeader title={t('globalOptions.tabs.advanced')} description={t('globalOptions.advanced.description')} />
      <LoadState {...state} />
      {values && (
        <>
          <OptionsEditor scope="global" value={values.options} onChange={(options) => set({ options })} />
          <SaveBar {...bar} />
        </>
      )}
    </form>
  )
}
