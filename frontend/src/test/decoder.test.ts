import { describe, expect, it } from 'vitest'
import { md5, opById } from '@/lib/decoder'
import { decodeJwt, signHS, verifyHS, craftNone, analyzeJwt, crackHS, parseSecretList, COMMON_SECRETS, type DecodedJwt } from '@/lib/jwt'

describe('decoder transforms', () => {
  it('md5 matches known vectors', () => {
    expect(md5('')).toBe('d41d8cd98f00b204e9800998ecf8427e')
    expect(md5('abc')).toBe('900150983cd24fb0d6963f7d28e17f72')
    expect(md5('The quick brown fox jumps over the lazy dog')).toBe('9e107d9d372bb6826bd81d3542a419d6')
  })
  it('base64 round-trips unicode', () => {
    const e = opById('b64e')!.run('héllo →') as string
    expect(opById('b64d')!.run(e)).toBe('héllo →')
  })
  it('url and hex round-trip', () => {
    expect(opById('urld')!.run(opById('urle')!.run('a b&c=1') as string)).toBe('a b&c=1')
    expect(opById('hexd')!.run(opById('hexe')!.run('AB') as string)).toBe('AB')
  })
  it('rot13 is its own inverse', () => {
    const r = opById('rot13')!.run('Hello, World!') as string
    expect(r).toBe('Uryyb, Jbeyq!')
    expect(opById('rot13')!.run(r)).toBe('Hello, World!')
  })
})

describe('jwt', () => {
  it('decodes header and payload', () => {
    // {"alg":"HS256","typ":"JWT"}.{"sub":"1","name":"a"}
    const t = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwibmFtZSI6ImEifQ.x'
    const d = decodeJwt(t) as DecodedJwt
    expect(d.alg).toBe('HS256')
    expect(d.payload.name).toBe('a')
  })
  it('signs and verifies HS256 round-trip', async () => {
    const token = await signHS('{"alg":"HS256","typ":"JWT"}', '{"sub":"1"}', 'HS256', 's3cr3t')
    expect(await verifyHS(token, 's3cr3t')).toBe(true)
    expect(await verifyHS(token, 'wrong')).toBe(false)
  })
  it('crafts an alg=none token', () => {
    const t = craftNone('{"alg":"HS256","typ":"JWT"}', '{"admin":true}')
    expect(t.endsWith('.')).toBe(true)
    const d = decodeJwt(t) as DecodedJwt
    expect(d.alg).toBe('none')
    expect(d.payload.admin).toBe(true)
  })
  it('parses a secret list verbatim, dropping blanks, comments and dupes', () => {
    expect(parseSecretList('# header\n/leading-slash\r\nhas//double\n\nfoo bar\ndup\ndup\n'))
      .toEqual(['/leading-slash', 'has//double', 'foo bar', 'dup'])
  })
  it('cracks the HMAC secret by signing and verifying each word', async () => {
    const token = await signHS('{"alg":"HS256","typ":"JWT"}', '{"sub":"1"}', 'HS256', 'has//double')
    const hit = await crackHS(token, ['nope', 'also-nope', 'has//double', 'extra'])
    expect(hit.cracked).toBe(true)
    expect(hit.secret).toBe('has//double')
    const miss = await crackHS(token, ['nope', 'also-nope'])
    expect(miss.cracked).toBe(false)
  })
  it('ships a built-in common-secret list that cracks a weak token with no import', async () => {
    expect(COMMON_SECRETS.length).toBeGreaterThan(50)
    expect(COMMON_SECRETS).toContain('secret')
    const token = await signHS('{"alg":"HS256","typ":"JWT"}', '{"sub":"1"}', 'HS256', 'changeme')
    const res = await crackHS(token, COMMON_SECRETS)
    expect(res.cracked).toBe(true)
    expect(res.secret).toBe('changeme')
  })
  it('skips unusable candidates and rejects non-HMAC tokens', async () => {
    // The empty string is not a valid Web Crypto HMAC key: it must be skipped,
    // not abort the run, and the real secret later in the list still matches.
    const token = await signHS('{"alg":"HS256","typ":"JWT"}', '{"sub":"1"}', 'HS256', 'real')
    const hit = await crackHS(token, ['', 'real'])
    expect(hit.cracked).toBe(true)
    expect(hit.secret).toBe('real')
    await expect(crackHS(craftNone('{"alg":"HS256"}', '{"sub":"1"}'), ['x'])).rejects.toThrow()
  })
  it('flags alg=none and missing exp', () => {
    const d = decodeJwt(craftNone('{"alg":"HS256"}', '{"sub":"1"}')) as DecodedJwt
    const f = analyzeJwt(d)
    expect(f.some((x) => x.title === 'alg = none' && x.severity === 'critical')).toBe(true)
    expect(f.some((x) => x.title === 'No expiry (exp)')).toBe(true)
  })
})
