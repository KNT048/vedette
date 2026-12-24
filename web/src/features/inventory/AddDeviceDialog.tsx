import { useRef, useState, type FormEvent, type RefObject } from 'react'
import { Link, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useOutcomeWords } from '@/components/common/ActionResult'
import { Dialog, DialogContent, DialogFooter, DialogClose, useDialogDirty } from '@/components/ui/dialog'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { Field, Input, focusFirstInvalid, useBlurCheck } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { kindLabel } from '@/lib/deviceTypes'
import { useAddDevice, useDeviceAction, useDevices, useIgnoredDevices } from './api'
import { nameOf } from './nameOf'
import { ProductPicker, productFields, type ChosenProduct } from './ProductPicker'
import { IPV4_RE_UI, windowsVersion } from './validate'
import type { AddWith } from './CheckState'
import { errorText } from '@/lib/errorText'
import { firstCheckWords, isLocalIp, ScanOnAddField, useScanOnAdd } from '@/features/scanning/ScanOnAdd'

/** What the form adds (#849): `device`, the Manual method of Add a device (an IP or a host name, and the product it runs; #829 item 2:
 *  never a nameless, addressless row); `software` on a device (its page); `declared`, a product with no device (Settings › Declared software). */
export type AddMode = 'device' | 'software' | 'declared'

/** `seed`: the product search typed in when it opens; `maker` searched instead when nothing has the seed's name; `version` filled in
 *  (a version Vedette read and could not match: the person checks it and presses Add, never saved without them). */
export function AddForm({ mode, onDone, deviceId, listOpenRef, seed, maker, version: readVersion, build }: { mode: AddMode; onDone: () => void; deviceId?: string; listOpenRef: RefObject<boolean>; seed?: string; maker?: string; version?: string; build?: boolean }) {
  const { t } = useTranslation(['inventory', 'scanning'])
  const navigate = useNavigate()
  const [product, setProduct] = useState<ChosenProduct | null>(null)
  const [version, setVersion] = useState(readVersion ?? '')
  const [name, setName] = useState('')
  const [ip, setIp] = useState('')
  const [ipErr, setIpErr] = useState<string | null>(null)
  const [productErr, setProductErr] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [dup, setDup] = useState<{ id: string; name: string; ignored?: boolean } | null>(null)
  const devices = useDevices()
  const ignoredDevices = useIgnoredDevices(false) // Read only when an address is taken by a device the list leaves out
  const addDevice = useAddDevice()
  const addSoftware = useDeviceAction(deviceId ?? '').addSoftware
  const scan = useScanOnAdd()
  const pending = addDevice.isPending || addSoftware.isPending || scan.run.isPending
  const say = useOutcomeWords()
  // an added device is in the automatic scans unless an administrator unticks it; its first check is asked for now (a local address)
  const includes = mode === 'device' && scan.on && isLocalIp(ip)

  useDialogDirty(!!(ip || name || product) || version !== (readVersion ?? ''))
  const ipBlur = useBlurCheck(ip, (v) => (IPV4_RE_UI.test(v.trim()) ? null : t('add.ipBad')))

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    // Add is never off without a reason: sent without a product, the form says what is missing where it is missing
    const bad = mode === 'device' ? (!ip.trim() && !name.trim() ? t('add.needAddress') : ip.trim() && !IPV4_RE_UI.test(ip.trim()) ? t('add.ipBad') : null) : null
    if (mode === 'device') setIpErr(bad)
    setProductErr(product ? null : t(mode === 'device' ? 'add.needProductDevice' : 'add.needProduct'))
    if (!product || bad) { focusFirstInvalid(e.currentTarget); return }
    setError(null)
    // left empty (the person does not know it): added all the same, and the outcome says what that means, as the device then shows
    const noVersion = version.trim() ? '' : ` ${t('add.noVersionNote')}`
    if (mode === 'software' && deviceId) {
      addSoftware.mutate({ ...productFields(product), version: windowsVersion(product.display, version.trim()) || undefined }, {
        onSuccess: (r) => {
          say.toast(r.outcome, { said: (r.kev_cves > 0 ? t('add.softwareDoneKev', { name: product.display, count: r.kev_cves }) : t('add.softwareDone', { name: product.display })) + noVersion, device: { id: deviceId, name: product.display }, here: true })
          onDone()
        },
        onError: (er) => setError(errorText(er)),
      })
      return
    }
    const where = mode === 'device' ? { name: name.trim() || undefined, ip: ip.trim() || undefined } : {}
    setDup(null)
    addDevice.mutate({ ...productFields(product), version: (!product.makerOnly && windowsVersion(product.display, version.trim())) || undefined, ...where, ...(mode === 'device' ? scan.choice : {}) }, {
      onSuccess: async (r) => {
        // a device is named as the list names it (the name typed, else its address), with the product it runs
        const device = name.trim() || ip.trim()
        const msg = mode === 'declared'
          ? (r.kev_cves > 0 ? t('declaredPage.doneKev', { name: r.display, count: r.kev_cves }) : t('declaredPage.done', { name: r.display }))
          : product.makerOnly ? t('add.doneDeviceMaker', { name: device, maker: r.display })
          : (r.kev_cves > 0 ? t('add.doneDeviceKev', { name: device, product: r.display, count: r.kev_cves }) : t('add.doneDevice', { name: device, product: r.display }))
        // its first check, asked for now (an address to check, the device included): the outcome says when it comes
        const first = includes ? firstCheckWords(t, scan, await scan.firstChecks([r.id])) : ''
        // a maker alone has no version to miss: its line already says what to add
        say.toast(r.outcome, { said: (first ? `${msg} ${first}` : msg) + (product.makerOnly ? '' : noVersion), device: { id: r.id, name: device || r.display } }, mode === 'declared' ? undefined : { action: { label: t('add.openDevice'), onClick: () => void navigate(`/devices/${r.id}`) } })
        onDone()
      },
      onError: (er) => {
        setError(errorText(er))
        // 409 duplicate_ip: the device is already in the list; open it from here instead of searching for it (#842).
        const at = ip.trim()
        const isDup = er instanceof ApiError && er.code === 'duplicate_ip'
        const same = isDup ? devices.data?.items.find((d) => d.ip === at) : undefined
        setDup(same ? { id: same.id, name: nameOf(same, kindLabel(same.kind)) } : null)
        // review r1 L9 of #945: an ignored device holds the address; the Devices list leaves it out, so look there and say so
        if (isDup && !same) {
          void ignoredDevices.refetch().then((r) => {
            const hit = r.data?.items.find((d) => d.ip === at)
            if (hit) setDup({ id: hit.id, name: nameOf(hit, kindLabel(hit.kind)), ignored: true })
          })
        }
      },
    })
  }

  return (
    <form onSubmit={submit} className="grid grid-cols-1 gap-4" noValidate>
      {mode === 'device' ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <Field label={t('add.ip')} htmlFor="add-ip" hint={t('add.ipHint')} error={ipErr ?? ipBlur.error ?? undefined}>
            <Input id="add-ip" inputMode="decimal" value={ip} onBlur={ipBlur.onBlur} onChange={(e) => { setIp(e.target.value); setIpErr(null) }} placeholder="192.168.10.25" />
          </Field>
          <Field label={t('add.name')} htmlFor="add-name" hint={t('add.nameHint')}>
            <Input id="add-name" value={name} onChange={(e) => { setName(e.target.value); setIpErr(null) }} maxLength={64} />
          </Field>
        </div>
      ) : null}
      <ProductPicker value={product} onChange={(p) => { setProduct(p); if (p) setProductErr(null) }} label={mode === 'device' ? t('add.productRuns') : t('add.product')} listOpenRef={listOpenRef} error={productErr} seed={seed} fallback={maker} makerOnly={mode === 'device'} />
      {/* a maker alone has no version: a version needs the product it is of */}
      {product?.makerOnly ? null : (
        <Field label={t('add.version')} htmlFor="add-version" hint={build ? t('add.buildHint') : product?.version_hint || t('add.versionHint')}>
          <Input id="add-version" value={version} onChange={(e) => setVersion(e.target.value)} placeholder={build ? '26100.7092' : t('add.versionPlaceholder')} maxLength={40} />
        </Field>
      )}
      {mode === 'device' ? <ScanOnAddField s={scan} label={t('scanning:addScan.label')} ip={ip} /> : null}
      {error ? <Notice tone="danger" role="alert" className="mb-0" title={error}
        actions={dup ? <Link to={`/devices/${encodeURIComponent(dup.id)}`} onClick={onDone} className="text-sm link">{t(dup.ignored ? 'add.openIgnored' : 'add.openExisting', { name: dup.name })}</Link> : undefined} /> : null}
      <DialogFooter>
        <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
        <Button type="submit" variant="primary" busy={pending} busyLabel={t('common:busy.adding')}>{t('add.submit')}</Button>
      </DialogFooter>
    </form>
  )
}

/** S-INV-2: pick a suggestion, Add = 3 clicks. "Add software" on a device page (`deviceId`) and Settings › Declared software
 *  (`declared`) use it on its own; adding a device goes through the Add a device dialog (AddDialog, #849). */
/** `with`: what the check card opens it with (CheckState AddWith): the search typed in, the maker searched when nothing has that name,
 *  the version filled in, and its words ("Add its firmware" for a device whose maker and model are known and whose version is not;
 *  "Pick its product" for a version Vedette read and cannot match). */
export function AddDeviceDialog({ open, onOpenChange, deviceId, declared, with: w }: { open: boolean; onOpenChange: (o: boolean) => void; deviceId?: string; declared?: boolean; with?: AddWith }) {
  const { t } = useTranslation('inventory')
  const listOpenRef = useRef(false)
  const words = declared ? { title: t('declaredPage.addTitle'), body: t('declaredPage.addBody') }
    : w?.purpose === 'match' ? { title: t('add.matchTitle'), body: t('add.matchBody') }
    : w?.purpose === 'firmware' ? { title: t('add.firmwareTitle'), body: t('add.firmwareBody') }
    : w?.purpose === 'build' ? { title: t('add.buildTitle'), body: t('add.buildBody') }
    : { title: t('add.softwareTitle'), body: t('add.softwareBody') }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={words.title} description={words.body} info={declared ? t('declaredPage.addInfo') : undefined}
        onEscapeKeyDown={(e) => { if (listOpenRef.current) e.preventDefault() }}>
        <AddForm mode={declared ? 'declared' : 'software'} deviceId={deviceId} onDone={() => onOpenChange(false)} listOpenRef={listOpenRef} seed={w?.seed} maker={w?.maker} version={w?.version} build={w?.purpose === 'build'} />
      </DialogContent>
    </Dialog>
  )
}
