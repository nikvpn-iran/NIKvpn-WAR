import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api, ApiError } from '../src/api.ts'
import { isTunnelHealthy, probePresentation, safeExternalUrl, safeFilename } from '../src/utils.ts'

test('only HTTPS/profile success with tunnel vantage is presented as tunnel health', () => {
  const result = { status: 'healthy', vantage: 'tunnel', kind: 'https' }
  assert.equal(isTunnelHealthy(result), true)
  assert.equal(isTunnelHealthy({ ...result, kind: 'profile' }), true)
  for (const variant of [
    { status: 'reachable' }, { status: 'failed' }, { vantage: 'direct' },
    { vantage: '' }, { kind: 'tcp' }, { kind: 'dns' }, { kind: 'http' },
  ]) {
    assert.equal(isTunnelHealthy({ ...result, ...variant }), false)
    assert.notEqual(probePresentation({ ...result, ...variant }).tone, 'good')
  }
  assert.equal(isTunnelHealthy(undefined), false)
})

test('DNS and HTTP reachability are not mislabelled as TCP or tunnel health', () => {
  assert.match(probePresentation({ status: 'reachable', kind: 'dns', vantage: 'direct' }).label, /DNS/)
  assert.match(probePresentation({ status: 'reachable', kind: 'tcp', vantage: 'direct' }).label, /TCP/)
  assert.match(probePresentation({ status: 'reachable', kind: 'https', vantage: 'direct' }).label, /تونل تأیید نشد/)
})

test('external source links reject executable schemes and embedded credentials', () => {
  for (const link of ['javascript:alert(1)', 'data:text/html,test', '//evil.test/path', 'https://name:secret@example.com/']) {
    assert.equal(safeExternalUrl(link), undefined)
  }
  assert.equal(safeExternalUrl('https://github.com/XTLS/Xray-core'), 'https://github.com/XTLS/Xray-core')
  assert.equal(safeFilename('../../private\\secrets\r\n.zip').includes('/'), false)
  assert.equal(safeFilename('../../private\\secrets\r\n.zip').includes('\\'), false)
  assert.doesNotMatch(safeFilename('bad\r\nfile.zip'), /[\r\n]/)
})

test('API mutations stay same-origin, send JSON, and encode resource IDs', async t => {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (path, options) => {
    calls.push({ path, options })
    return new Response('{"ok":true}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  })
  await api.activateProfile('name/../?x')
  await api.stopProfile('profile-1')
  await api.deleteNode('node-1')
  assert.equal(calls[0].path, '/api/profiles/name%2F..%2F%3Fx/activate')
  assert.equal(calls[0].options.body, '{}')
  for (const { path, options } of calls) {
    assert.ok(path.startsWith('/api/'))
    assert.equal(options.credentials, 'same-origin')
    assert.equal(options.cache, 'no-store')
    assert.equal(options.redirect, 'error')
    assert.equal(options.headers['Content-Type'], 'application/json')
  }
})

test('rejected mutations and HTML proxy errors never become success data', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('{"error":"Validation failed"}', { status: 422 }))
  await assert.rejects(api.activateProfile('id'), error => error instanceof ApiError && error.status === 422 && error.message === 'Validation failed')
  globalThis.fetch = async () => new Response('<script>secret</script>', { status: 502 })
  await assert.rejects(api.state(), error => error instanceof ApiError && error.status === 502 && !error.message.includes('<script>'))
})

test('unauthenticated and network failures have distinct, non-sensitive errors', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('{}', { status: 401 }))
  await assert.rejects(api.state(), error => error instanceof ApiError && error.status === 401)
  globalThis.fetch = async () => { throw new Error('private connection detail') }
  await assert.rejects(api.state(), error => error instanceof ApiError && error.status === 0 && !error.message.includes('private'))
})

test('private downloads do not return error responses or empty files as bundles', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('{"error":"Wrong passphrase"}', { status: 422 }))
  await assert.rejects(api.backup('a secure test passphrase'), error => error instanceof ApiError && error.status === 422)
  globalThis.fetch = async () => new Response('', { status: 200 })
  await assert.rejects(api.offline(), error => error instanceof ApiError)
  globalThis.fetch = async () => new Response('ZIP bytes', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="private.zip"' } })
  const file = await api.nodeBundle('node', ['server-profile'])
  assert.equal(file.filename, 'private.zip')
  assert.equal(await file.blob.text(), 'ZIP bytes')
})
