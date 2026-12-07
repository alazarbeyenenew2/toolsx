// Encoding/decoding transforms for the Decoder tool. All operate on strings;
// byte-level ops use UTF-8. Hashes are async (Web Crypto, plus a small MD5).

const enc = new TextEncoder()
const dec = new TextDecoder()

function bytesToBase64(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i])
  return btoa(s)
}
function base64ToBytes(s: string): Uint8Array {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

const b64encode = (s: string) => bytesToBase64(enc.encode(s))
const b64decode = (s: string) => dec.decode(base64ToBytes(s.replace(/\s+/g, '')))
const b64urlEncode = (s: string) => b64encode(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const b64urlDecode = (s: string) => {
  let t = s.replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '')
  while (t.length % 4) t += '='
  return dec.decode(base64ToBytes(t))
}

const urlEncode = (s: string) => encodeURIComponent(s)
const urlDecode = (s: string) => decodeURIComponent(s.replace(/\+/g, '%20'))
const urlEncodeAll = (s: string) => Array.from(enc.encode(s)).map((b) => '%' + b.toString(16).padStart(2, '0').toUpperCase()).join('')

const htmlEncode = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string))
const htmlDecode = (s: string) => {
  const el = document.createElement('textarea')
  el.innerHTML = s
  return el.value
}

const hexEncode = (s: string) => Array.from(enc.encode(s)).map((b) => b.toString(16).padStart(2, '0')).join('')
const hexDecode = (s: string) => {
  const clean = s.replace(/0x/gi, '').replace(/[\s:,]+/g, '')
  const bytes = new Uint8Array(Math.floor(clean.length / 2))
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.substr(i * 2, 2), 16)
  return dec.decode(bytes)
}

const rot13 = (s: string) => s.replace(/[a-zA-Z]/g, (c) => {
  const base = c <= 'Z' ? 65 : 97
  return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base)
})
const reverse = (s: string) => Array.from(s).reverse().join('')

async function webHash(algo: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512', s: string): Promise<string> {
  const buf = await crypto.subtle.digest(algo, enc.encode(s))
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('')
}

// --- MD5 (compact, byte-oriented; used only as a hash transform) ---
export function md5(input: string): string {
  const msg = enc.encode(input)
  const s = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21]
  const K: number[] = []
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296)
  const ml = msg.length * 8
  const withOne = new Uint8Array((((msg.length + 8) >> 6) + 1) * 64)
  withOne.set(msg)
  withOne[msg.length] = 0x80
  const dv = new DataView(withOne.buffer)
  dv.setUint32(withOne.length - 8, ml >>> 0, true)
  dv.setUint32(withOne.length - 4, Math.floor(ml / 4294967296), true)
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476
  const rol = (x: number, c: number) => (x << c) | (x >>> (32 - c))
  for (let off = 0; off < withOne.length; off += 64) {
    const M: number[] = []
    for (let i = 0; i < 16; i++) M[i] = dv.getUint32(off + i * 4, true)
    let A = a0, B = b0, C = c0, D = d0
    for (let i = 0; i < 64; i++) {
      let F: number, g: number
      if (i < 16) { F = (B & C) | (~B & D); g = i }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16 }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16 }
      else { F = C ^ (B | ~D); g = (7 * i) % 16 }
      F = (F + A + K[i] + M[g]) | 0
      A = D; D = C; C = B
      B = (B + rol(F, s[i])) | 0
    }
    a0 = (a0 + A) | 0; b0 = (b0 + B) | 0; c0 = (c0 + C) | 0; d0 = (d0 + D) | 0
  }
  const hex = (n: number) => Array.from({ length: 4 }, (_, i) => ((n >>> (i * 8)) & 0xff).toString(16).padStart(2, '0')).join('')
  return hex(a0) + hex(b0) + hex(c0) + hex(d0)
}

/** Guess-and-decode: strips the first layer it can recognise. */
function smartDecode(s: string): string {
  const t = s.trim()
  if (/%[0-9a-fA-F]{2}/.test(t)) { try { return urlDecode(t) } catch { /* next */ } }
  if (/^[0-9a-fA-F\s:]+$/.test(t) && t.replace(/[\s:]/g, '').length % 2 === 0) { try { return hexDecode(t) } catch { /* next */ } }
  if (/^[A-Za-z0-9_-]+={0,2}$/.test(t) && t.length % 4 !== 1) { try { return b64urlDecode(t) } catch { /* next */ } }
  if (/&[a-z#0-9]+;/i.test(t)) return htmlDecode(t)
  return s
}

export interface Op {
  id: string
  label: string
  group: 'Decode' | 'Encode' | 'Hash' | 'Misc'
  run: (s: string) => string | Promise<string>
}

export const OPS: Op[] = [
  { id: 'b64d', label: 'Base64', group: 'Decode', run: b64decode },
  { id: 'b64urld', label: 'Base64URL', group: 'Decode', run: b64urlDecode },
  { id: 'urld', label: 'URL', group: 'Decode', run: urlDecode },
  { id: 'htmld', label: 'HTML', group: 'Decode', run: htmlDecode },
  { id: 'hexd', label: 'Hex', group: 'Decode', run: hexDecode },
  { id: 'b64e', label: 'Base64', group: 'Encode', run: b64encode },
  { id: 'b64urle', label: 'Base64URL', group: 'Encode', run: b64urlEncode },
  { id: 'urle', label: 'URL', group: 'Encode', run: urlEncode },
  { id: 'urleall', label: 'URL (all)', group: 'Encode', run: urlEncodeAll },
  { id: 'htmle', label: 'HTML', group: 'Encode', run: htmlEncode },
  { id: 'hexe', label: 'Hex', group: 'Encode', run: hexEncode },
  { id: 'md5', label: 'MD5', group: 'Hash', run: (s) => md5(s) },
  { id: 'sha1', label: 'SHA-1', group: 'Hash', run: (s) => webHash('SHA-1', s) },
  { id: 'sha256', label: 'SHA-256', group: 'Hash', run: (s) => webHash('SHA-256', s) },
  { id: 'sha384', label: 'SHA-384', group: 'Hash', run: (s) => webHash('SHA-384', s) },
  { id: 'sha512', label: 'SHA-512', group: 'Hash', run: (s) => webHash('SHA-512', s) },
  { id: 'rot13', label: 'ROT13', group: 'Misc', run: rot13 },
  { id: 'reverse', label: 'Reverse', group: 'Misc', run: reverse },
  { id: 'smart', label: 'Smart decode', group: 'Misc', run: smartDecode },
]

export const opById = (id: string) => OPS.find((o) => o.id === id)
