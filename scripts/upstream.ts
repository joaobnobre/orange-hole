// Imported only by the temporary smoke-test entry point. No external DNS.
globalThis.fetch = async (input, init) => {
  const request = new Request(input, init)
  const url = new URL(request.url)
  if (url.hostname === 'raw.githubusercontent.com' && request.method === 'GET') {
    const source = url.pathname.split('/')[1].toLowerCase()
    const prefix = source === 'hagezi' ? '' : '0.0.0.0 '
    const lines = Array.from(
      { length: source === 'hagezi' ? 81_000 : 41_000 },
      (_, i) => prefix + i + '.' + source + '.example.org',
    )
    return new Response(lines.join('\n'), { headers: { 'Content-Type': 'text/plain' } })
  }
  const question = new Uint8Array(await request.arrayBuffer())
  if (request.method !== 'POST' || new URL(request.url).protocol !== 'https:') {
    throw Error('unexpected upstream')
  }
  const end = question.indexOf(0, 12) + 5
  const count = question[12] === 5 ? 40 : 1
  const opt = question[11] ? [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 5, 0, 12, 0, 1, 42] : []
  const answer = new Uint8Array(end + count * 16 + opt.length)
  answer.set(opt, end + count * 16)
  answer.set(question.slice(0, end))
  answer.set([129, 128, 0, 1, 0, count, 0, 0, 0, question[11]], 2)
  for (let i = 0; i < count; i++) {
    answer.set([192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, i + 1], end + i * 16)
  }
  return new Response(answer, {
    headers: { 'Content-Type': 'application/dns-message' },
  })
}
