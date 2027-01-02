import { readFileSync as read, writeFileSync, readdirSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { gzipSync, gunzipSync } from 'node:zlib'
import assert from 'node:assert/strict'

const check = process.argv[2] === '--check'
assert(process.argv.length === 2 || (check && process.argv.length === 3), 'node tools/index.mjs [--check]')
const base = 'https://nhk-downloads.vimgal-discord0w0.workers.dev/debs/'
const text = path => read(path, 'utf8').replaceAll('\r\n', '\n')
const hashes = { MD5Sum: 'md5', SHA1: 'sha1', SHA256: 'sha256', SHA512: 'sha512' }
const digest = (data, field) => createHash(hashes[field]).update(data).digest('hex')
const tar = (args, input) => execFileSync('tar', args, { input, maxBuffer: 16777216 })
const fields = ['Package', 'Version', 'Architecture']
function identity(record) {
  return fields.map(field => {
    const value = record.match(new RegExp('^' + field + ': (.+)$', 'm'))?.[1]
    assert(value, 'Missing ' + field)
    return value.trim()
  }).join('_')
}

// Keep editorial overrides, including the author and description.
const records = new Map()
for (const record of text('Packages').trimEnd().split(/\n\n+/)) {
  const key = identity(record)
  assert(!records.has(key), 'Duplicate ' + key)
  records.set(key, record)
}
const seen = new Set()
for (const file of readdirSync('debs').filter(f => f.endsWith('.deb')).sort()) {
  const path = 'debs/' + file
  const member = tar(['-tf', path]).toString().split(/\r?\n/).find(x => /^control\.tar(\.\w+)?$/.test(x))
  assert(member, path)
  const control = tar(['-xOf', '-', '*control'], tar(['-xOf', path, member])).toString().replaceAll('\r\n', '\n').trimEnd()
  const key = identity(control)
  assert.equal(file, key + '.deb')
  const data = read(path)
  const previous = records.get(key)
  if (previous) assert.equal(previous.match(/^SHA256: (.+)$/m)?.[1], digest(data, 'SHA256'), path)
  const metadata = (previous ?? control).split('\n').filter(line =>
    !/^(Filename|Size|MD5Sum|SHA1|SHA256|SHA512):/i.test(line))
  const url = base + encodeURIComponent(file)
  metadata.push('Filename: ' + url, 'Size: ' + data.length)
  for (const field in hashes) metadata.push(field + ': ' + digest(data, field))
  records.set(key, metadata.join('\n'))
  seen.add(key)
}
for (const key of records.keys()) assert(seen.has(key), 'Missing DEB for ' + key)
const Packages = Buffer.from([...records.values()].join('\n\n') + '\n\n')
const bzip = (flag, input) => execFileSync(process.env.BZIP2_EXE ||
  (process.platform === 'win32' ? 'C:/Program Files/Git/usr/bin/bzip2.exe' : 'bzip2'),
  [flag], { input, maxBuffer: 67108864 })
const files = { Packages, 'Packages.gz': gzipSync(Packages, { level: 9 }), 'Packages.bz2': bzip('-9c', Packages) }
if (check) {
  assert.equal(Packages.toString(), text('Packages'))
  for (const name of ['Packages.gz', 'Packages.bz2']) files[name] = read(name)
}
assert(gunzipSync(files['Packages.gz']).equals(Packages))
assert(bzip('-dc', files['Packages.bz2']).equals(Packages))
let release = text('Release').split('\nMD5Sum:')[0] + '\n'
if (!check) release = release.replace(/^Date: .*$/m, 'Date: ' + new Date().toUTCString())
for (const field in hashes) {
  release += field + ':\n'
  for (const [name, data] of Object.entries(files))
    release += ' ' + digest(data, field) + ' ' + data.length + ' ' + name + '\n'
}
if (check) {
  assert.equal(release, text('Release'))
  console.log('Verified packages:', seen.size)
} else {
  for (const [name, data] of Object.entries({ ...files, Release: release })) writeFileSync(name, data)
}
