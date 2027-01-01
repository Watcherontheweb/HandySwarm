import Modal from './Modal'
import { useT } from '../lib/i18n'

/** A small yes/no confirmation dialog. */
export default function Confirm({ title, body, confirmLabel, danger, onConfirm, onClose }: {
  title: string
  body: string
  confirmLabel?: string
  danger?: boolean
  onConfirm: () => void
  onClose: () => void
}) {
  const t = useT()
  const acceptClass = danger ? 'bg-danger hover:brightness-110' : 'bg-accent hover:brightness-110'
  const accept = () => {
    onConfirm()
    onClose()
  }
  return (
    <Modal title={title} onClose={onClose} footer={
      <div className="flex justify-end gap-2">
        <button type="button" className="btn-ghost bg-bg-3 px-3 py-1.5" onClick={onClose} data-confirm-cancel>{t('Cancel')}</button>
        <button type="button" className={'rounded-md px-3 py-1.5 font-semibold text-white ' + acceptClass} onClick={accept} data-confirm-ok>{confirmLabel ?? t('Confirm')}</button>
      </div>
    }>
      <p className="text-sm text-text-1" data-confirm-body>{body}</p>
    </Modal>
  )
}
