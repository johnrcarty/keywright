// Exercise the uncompiled plugin against the SDK contract without shipping a Node toolchain.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'

const path = new URL('../keywright/desktop/plugin.js', import.meta.url)
const source = await readFile(path, 'utf8')
const moduleUrl = code => 'data:text/javascript;base64,' + Buffer.from(code).toString('base64')
const sdk = moduleUrl(`export const COMPOSER_AREAS = {top:'composer.top'}, host = {},
  Button = 'button', Codicon = 'i', useComposerSession = null, useValue = null, useQuery = null`)
const react = moduleUrl(`export const useState = null, useEffect = null, jsx = null, jsxs = null`)
const plugin = await import(moduleUrl(source.replaceAll('@hermes/plugin-sdk', sdk)
  .replaceAll('react/jsx-runtime', react).replaceAll("'react'", `'${react}'`)))
const row = { v: 1, origin: 'https://broker.example.org', broker: 'a'.repeat(64), request_id: 'req_test',
  kind: 'ssh_run', resource: 'web', event: 'approval.requested', wait_until: 120, expires: 225, until: 285 }

test('registers in composer, not in the transcript or approval transport', () => {
  assert.equal(plugin.default?.id, 'keywright')
  const slots = []
  plugin.default.register({register: slot => slots.push(slot)})
  assert.deepEqual(slots.map(slot => slot.area), ['composer.top'])
})

test('a tile only reads from its verified gateway and profile, even with a reused chat ID', () => {
  const owner = { connectionId: 'local', profile: 'default' }
  assert.equal(typeof plugin.ownsRoute, 'function')
  assert.equal(plugin.ownsRoute(owner, 'local', 'default'), true)
  assert.equal(plugin.ownsRoute(owner, 'other', 'default'), false)
  assert.equal(plugin.ownsRoute(owner, 'local', 'different'), false)
  assert.equal(plugin.ownsRoute(null, 'local', 'default'), false)
  assert.equal(plugin.ownsRoute({ connectionId: '', profile: 'default' }, '', 'default'), false)
})

test('only valid pending requests get a safe, unsigned review link', () => {
  assert.equal(typeof plugin.cardView, 'function')
  const view = plugin.cardView(row, 100)
  assert.equal(view.url, 'https://broker.example.org/ui/requests/req_test')
  assert.match(view.timer, /2:05/)
  for (const origin of ['', 'javascript:alert(1)', 'http://broker.example.org', 'https://user@broker.example.org',
    'https://broker.example.org/d/signed', 'https://a.example?x', 'https://a.example#x']) {
    assert.ok(!plugin.cardView({...row, origin}, 100)?.url)
  }
  for (const bad of [{request_id: '../oops'}, {event: 'approval.decide'}, {resource: '<img>'}, {v: true}]) {
    assert.equal(plugin.cardView({...row, ...bad}, 100), null)
  }
})

test('passkey shortcuts are opt-in review intents and never authorization URLs', () => {
  const view = values => plugin.cardView({...row, passkeys:true, ...values}, 100)
  assert.deepEqual(view({}).actions, [
    { label: 'Allow once…', url: 'https://broker.example.org/ui/requests/req_test/confirm/once' },
    { label: 'Deny…', url: 'https://broker.example.org/ui/requests/req_test/confirm/deny' }
  ])
  for (const attrs of [{passkeys:undefined}, {passkeys:'true'}, {kind:'access_request'},
    {origin:''}, {origin:'http://localhost'}, {expires:99}, {event:'approval.approved'}]) {
    assert.ok(!view(attrs)?.actions?.length)
  }
})

test('local wait end is not broker expiry; terminal and stale cards cannot authorize', () => {
  assert.equal(typeof plugin.cardView, 'function')
  const view = (attrs, now) => plugin.cardView({...row, ...attrs}, now)
  assert.match(view({expires: 0}, 100).timer, /CLI wait.*0:20/)
  assert.ok(view({}, 121).url)
  assert.match(view({}, 121).note, /wait/i)
  assert.match(view({origin: ''}, 121).note, /wait/i)
  assert.ok(!view({}, 225).url)
  assert.equal(view({}, 285), null)
  for (const event of ['approval.approved', 'approval.denied', 'approval.expired', 'operation.completed',
    'operation.failed', 'operation.unknown']) {
    const state = view({event}, 115)
    assert.ok(state.title && !state.url && !state.timer)
  }
  const unknown = view({event:'operation.unknown'}, 100)
  assert.equal(unknown.title, 'Outcome unknown')
  assert.equal(unknown.tone, 'orange')
  assert.match(unknown.note, /do not retry/i)
})

test('withholding warns that the tool already ran without claiming success or failure', () => {
  const view = plugin.cardView({...row, kind:'mcp', event:'operation.withheld'}, 100)
  assert.equal(view?.title, 'Result withheld')
  assert.equal(view.tone, 'orange')
  assert.match(view.note, /tool already ran/i)
  assert.match(view.note, /do not retry/i)
  assert.ok(!view.url && !view.timer)
})
