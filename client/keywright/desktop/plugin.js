// Plain ESM: Hermes loads this file directly, using its own React and theme.
import { Button, Codicon, COMPOSER_AREAS, host, useComposerSession, useQuery, useValue } from '@hermes/plugin-sdk'
import { useEffect, useState } from 'react'
import { jsx, jsxs } from 'react/jsx-runtime'

const labels = {
  ssh_run: 'SSH command', ssh_get: 'File download', ssh_put: 'File upload', ssh_capture: 'SSH capture',
  access_request: 'Access request only', mcp: 'MCP tool', doordash_shop: 'Shopping request'
}
const outcomes = {
  'approval.approved': ['Approved', 'check', 'success'],
  'approval.denied': ['Denied', 'circle-slash', 'red'],
  'approval.expired': ['Expired', 'clock', 'text-secondary'],
  'operation.completed': ['Operation returned', 'check-all', 'success'],
  'operation.failed': ['Operation failed', 'error', 'red'],
  'operation.unknown': ['Outcome unknown', 'warning', 'orange',
    'Do not retry. Check whether the operation took effect.'],
  'operation.withheld': ['Result withheld', 'warning', 'orange',
    'The tool already ran. Do not retry. Ask an administrator to review the audit log.']
}
const pending = 'approval.requested'
const seconds = () => Math.floor(Date.now() / 1000)

function reviewUrl(origin, id) {
  // The backend pins this origin to the broker fingerprint. Never open an event URL or a decision link.
  if (typeof origin !== 'string' || !/^https?:\/\/(?:[a-z0-9.-]+|\[::1\])(?::\d{1,5})?$/i.test(origin)) return ''
  try {
    const url = new URL(origin)
    if (url.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) return ''
    return `${url.origin}/ui/requests/${id}`
  } catch {
    return ''
  }
}

export function cardView(row, now) {
  if (row?.v !== 1 || typeof row.request_id !== 'string' || !/^req_[A-Za-z0-9_-]{1,64}$/.test(row.request_id) ||
      typeof row.broker !== 'string' || !/^[a-f0-9]{64}$/.test(row.broker) || typeof row.event !== 'string' ||
      !Number.isSafeInteger(row.until) || row.until <= now) return null
  const { kind, resource = '', expires = 0, wait_until: wait = 0 } = row
  if (typeof resource !== 'string' || !/^[A-Za-z0-9_.-]{0,63}$/.test(resource) ||
      ![expires, wait].every(n => Number.isSafeInteger(n) && n >= 0) ||
      (kind !== undefined && (typeof kind !== 'string' || !Object.hasOwn(labels, kind)))) return null
  const detail = [labels[kind] || 'Access request', resource].filter(Boolean).join(' · ')
  if (row.event !== pending) {
    if (!Object.hasOwn(outcomes, row.event)) return null
    const [title, icon, tone, note] = outcomes[row.event]
    return { title, icon, tone, detail, note }
  }
  if (expires && expires <= now) {
    return { title: 'Approval window ended', icon: 'clock', tone: 'text-secondary', detail }
  }
  const url = reviewUrl(row.origin, row.request_id)
  const left = (expires || wait) - now
  const timer = left > 0 ? `${expires ? 'Expires in' : 'CLI wait'} ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : ''
  const waitNote = wait && wait <= now ? 'CLI wait ended.' : row.wait_until === 0 ? 'CLI not waiting.' : ''
  const actions = row.passkeys === true && kind === 'ssh_run' && url.startsWith('https://') ? [
    { label: 'Allow once…', url: `${url}/confirm/once` },
    { label: 'Deny…', url: `${url}/confirm/deny` }
  ] : []
  const note = [waitNote, actions.length ? 'Confirm your choice with a passkey in Keywright.' : '',
    !url ? 'No matching broker configured. Review in the Keywright dashboard.' : '']
    .filter(Boolean).join(' ')
  return { title: 'Approval required', icon: 'lock', tone: 'yellow', detail, note, timer, url, actions }
}

const line = { display: 'flex', alignItems: 'center', gap: '6px 10px', flexWrap: 'wrap' }
const muted = { color: 'var(--ui-text-secondary)', fontSize: 12 }

function Card({ ctx, row, view, dismiss }) {
  const [failed, setFailed] = useState(false)
  const { title, icon, tone, note, detail, timer, url } = view
  const color = `var(--ui-${tone})`
  const brokerUrl = reviewUrl(row.origin, row.request_id)
  const open = async destination => {
    const live = cardView(row, seconds())
    if (live?.url && (destination === live.url || live.actions.some(action => action.url === destination))) {
      setFailed(!await ctx.os.openExternal(destination))
    }
  }
  return jsxs('section', {
    'aria-label': `Keywright: ${title}`,
    style: { border: '1px solid var(--ui-stroke-secondary)', borderRadius: 10, padding: '10px 12px',
      background: 'var(--ui-bg-card)', color: 'var(--ui-text-primary)', fontSize: 13, overflowWrap: 'anywhere' },
    children: [
      jsxs('div', { style: line, children: [
        jsx(Codicon, { name: icon, size: 16, style: { color }, 'aria-hidden': true }),
        jsx('strong', { children: 'Keywright' }), jsx('span', { role: 'status', children: title }),
        jsx('span', { style: { ...muted, marginLeft: 'auto', fontVariantNumeric: 'tabular-nums' }, children: timer }),
        jsx(Button, { type: 'button', variant: 'ghost', size: 'xs', onClick: dismiss,
          'aria-label': 'Dismiss card without deciding', title: 'Dismiss card without deciding',
          children: jsx(Codicon, { name: 'close' }) })
      ] }),
      jsxs('div', { style: { ...line, marginTop: 6 }, children: [
        jsxs('div', { style: { flex: '1 1 180px', minWidth: 0 }, children: [
          jsx('div', { children: detail }),
          jsxs('div', { style: muted, children: [jsx('code', { children: row.request_id }),
            brokerUrl ? ` · ${new URL(brokerUrl).host}` : ` · ${row.broker.slice(0, 10)}`] })
        ] }),
        url && jsxs(Button, { type: 'button', size: 'sm', title: url, onClick: () => open(url),
          children: ['Review in Keywright', jsx(Codicon, { name: 'link-external', 'aria-hidden': true })] })
      ] }),
      !!view.actions?.length && jsx('div', { style: { ...line, marginTop: 8 }, children:
        view.actions.map(action => jsx(Button, { type: 'button', size: 'sm', title: action.url,
          onClick: () => open(action.url), children: action.label }, action.label)) }),
      note && jsx('div', { style: { ...muted, marginTop: 5 }, children: note }),
      failed && url && jsx('div', { role: 'alert', style: muted, children: `Open in your browser: ${url}` })
    ]
  })
}

function Cards({ ctx, rows }) {
  const [, tick] = useState(0)
  const [hidden, setHidden] = useState([])
  const now = seconds()
  const entries = []
  for (const row of rows) {
    const view = cardView(row, now)
    if (!view) continue
    const key = `${row.broker}:${row.request_id}`
    if (!hidden.includes(key)) entries.push(jsx(Card, { ctx, row, view,
      dismiss: () => setHidden(ids => [...ids.slice(-511), key]) }, key))
  }
  const ticking = entries.length > 0
  useEffect(() => {
    if (!ticking) return
    const timer = setInterval(() => tick(n => n + 1), 1000)
    return () => clearInterval(timer)
  }, [ticking])
  if (!ticking) return null
  return jsx('div', { style: { display: 'grid', gap: 6, maxHeight: '32vh', overflowY: 'auto', marginBottom: 6 },
    children: entries })
}

export function ownsRoute(owner, connection, profile) {
  return Boolean(connection && profile && owner?.connectionId === connection && owner.profile === profile)
}

function SessionCards({ ctx, sid, owner }) {
  const scope = [owner.connectionId, owner.profile]
  const request = (method, params) => {
    // host.request follows the active socket. Never retry an old query against a different owner.
    if (!ownsRoute(owner, host.state.connectionId.get(), host.state.profile.get())) return Promise.resolve(null)
    return host.request(method, params, 5000)
  }
  // An event is only a wake-up. Re-read the session snapshot after replay, reconnect or a tile switch.
  const [revision, refresh] = useState(0)
  useEffect(() => {
    const update = () => refresh(n => n + 1)
    const off = [pending, ...Object.keys(outcomes)].map(name =>
      host.onEvent(`plugin.keywright.${name}`, event => { if (event.session_id === sid) update() }))
    off.push(host.onEvent('gateway.ready', update))
    return () => off.forEach(dispose => dispose())
  }, [sid])
  const supported = useQuery({ queryKey: ['keywright', 'capability', ...scope], retry: 1, gcTime: 0,
    queryFn: async () => (await request('runtime.describe', {}))?.capabilities?.includes('plugin-rpc-v1') === true })
  const cards = useQuery({ queryKey: ['keywright', 'cards', ...scope, sid, revision], enabled: supported.data === true,
    retry: 1, gcTime: 0, staleTime: 0, refetchOnWindowFocus: true,
    queryFn: () => request('plugin.keywright.cards', { session_id: sid }) })
  return jsx(Cards, { ctx, rows: !cards.isError && Array.isArray(cards.data) ? cards.data : [] })
}

function Tile({ ctx, sid, stored }) {
  // The SDK reports ownership for the focused chat, not every composer. Remember only this
  // tile's verified owner when focus moves. An unresolved or ambiguous owner gets no card.
  const focusedId = useValue(host.state.focusedSessionId)
  const focusedStored = useValue(host.state.focusedStoredSessionId)
  const focusedOwner = useValue(host.state.focusedSessionOwner)
  const connection = useValue(host.state.connectionId)
  const profile = useValue(host.state.profile)
  const online = useValue(host.state.gateway) === 'open'
  const [lastOwner, remember] = useState(null)
  const focused = sid === focusedId && stored === focusedStored
  useEffect(() => { if (focused) remember(focusedOwner) }, [focused, focusedOwner])
  const owner = focused ? focusedOwner : lastOwner
  if (!online || !ownsRoute(owner, connection, profile)) return null
  return jsx(SessionCards, { ctx, sid, owner }, JSON.stringify([connection, profile]))
}

function Banner({ ctx }) {
  const { sessionId, storedSessionId } = useComposerSession()
  if (!sessionId || !storedSessionId || !host.state.focusedSessionOwner) return null
  return jsx(Tile, { ctx, sid: sessionId, stored: storedSessionId }, JSON.stringify([sessionId, storedSessionId]))
}

export default {
  id: 'keywright', name: 'Keywright', description: 'Review brokered access requests in the originating chat.',
  register(ctx) {
    ctx.register({ id: 'approvals', area: COMPOSER_AREAS.top, render: () => jsx(Banner, { ctx }) })
  }
}
