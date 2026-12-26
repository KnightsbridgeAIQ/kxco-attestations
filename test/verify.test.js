// Runs verify.js on records and keys published in this repository. The RPC
// address is closed on purpose, so only the offline checks decide the result.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const KEYS = join(ROOT, 'attestations', 'validator-keys.json')
const records = (n) => readFileSync(join(ROOT, 'attestations', `kxco-attestations-node${n}-latest.ndjson`), 'utf8')
  .split('\n').filter(Boolean).slice(0, 3).map((l) => JSON.parse(l))
const flip = (hex) => hex.slice(0, -1) + (hex.endsWith('0') ? '1' : '0')

function run(feed, keys = readFileSync(KEYS, 'utf8')) {
  const dir = mkdtempSync(join(tmpdir(), 'kxco-att-'))
  try {
    writeFileSync(join(dir, 'feed.ndjson'), feed.map((r) => JSON.stringify(r)).join('\n'))
    writeFileSync(join(dir, 'keys.json'), keys)
    return spawnSync(process.execPath, [join(ROOT, 'verify.js'), join(dir, 'feed.ndjson'),
      '--keys', join(dir, 'keys.json'), '--rpc', 'http://127.0.0.1:1'], { encoding: 'utf8' })
  } finally { rmSync(dir, { recursive: true, force: true }) }
}

for (const n of [1, 2, 3, 4]) {
  test(`validator ${n}: published records verify`, () => {
    const r = run(records(n))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /Verified: 3 {2}Failed: 0/)
  })
}

test('a changed signature is refused', () => {
  const [a] = records(1)
  const r = run([{ ...a, signatureHex: '0x' + (a.signatureHex[2] === '0' ? '1' : '0') + a.signatureHex.slice(3) }])
  assert.equal(r.status, 1)
  assert.match(r.stderr, /invalid ML-DSA-87 signature/)
})

test('a truncated signature is refused', () => {
  const [a] = records(1)
  assert.equal(run([{ ...a, signatureHex: a.signatureHex.slice(0, -2) }]).status, 1)
})

test('a changed block hash is refused', () => {
  const [a] = records(1)
  const r = run([{ ...a, blockHash: flip(a.blockHash) }])
  assert.equal(r.status, 1)
  assert.match(r.stderr, /message hash mismatch/)
})

test('a record claiming another validator is refused', () => {
  const [a] = records(1)
  assert.equal(run([{ ...a, validatorIndex: records(2)[0].validatorIndex }]).status, 1)
})

test('a key history with a changed rotation signature is refused', () => {
  const doc = JSON.parse(readFileSync(KEYS, 'utf8'))
  assert.ok(doc.rotations.length > 0)
  doc.rotations[0].signature.value = flip(doc.rotations[0].signature.value)
  const r = run(records(1), JSON.stringify(doc))
  assert.equal(r.status, 1)
  assert.match(r.stderr, /Key history refused/)
})
