import {
  ADMIN_TOKEN_MIN,
  ApiError,
  ChangeError,
  DECISIONS,
  LIMITS,
  TRANSPORTS,
  addClient,
  addDevice,
  addProfile,
  addRecord,
  addRules,
  createApi,
  createStore,
  backup,
  restore,
  getClient,
  getDevice,
  getProfile,
  isAdminToken,
  newId,
  newProfile,
  historyDomain,
  normalizeDomain,
  parseDomains,
  profileUse,
  randomToken,
  removeProfile,
  sha256Hex,
  summarize,
  typeName,
} from './lib.js'

const $ = (id) => document.getElementById(id)
const number = new Intl.NumberFormat('en-US')
const percent = new Intl.NumberFormat('en-US', { style: 'percent', maximumFractionDigits: 1 })
const dateTime = new Intl.DateTimeFormat('en-US', {
  day: '2-digit',
  month: 'short',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})
const plural = (count, one, many) => `${number.format(count)} ${count === 1 ? one : many}`

/** Append strings as text nodes, including untrusted DNS names. */
function h(tag, props = {}, ...children) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) {
      continue
    }
    if (key.startsWith('on')) {
      node.addEventListener(key.slice(2), value)
    } else if (key === 'value' || key === 'checked' || key === 'disabled') {
      node[key] = value
    } else {
      node.setAttribute(key, value === true ? '' : value)
    }
  }
  node.append(...children.flat().filter((child) => child !== undefined && child !== null && child !== false))
  if (tag === 'select' && props.value !== undefined) {
    node.value = props.value
  }
  return node
}

const paths = {
  tools: 'M10 3a7 7 0 1 1 0 14 7 7 0 0 1 0-14 M15 15l6 6',
  overview: 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  profiles: 'M12 3 4 6v6q0 5 8 9 8-4 8-9V6z M9 12l2 2 4-4',
  devices: 'M11 17H3V4h16v3 M7 20h4 M8 17v3 M15 10h6v11h-6z',
  ips: 'M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18 M3 12h18 M12 3q-8 9 0 18 8-9 0-18',
  history: 'M4 4v5h5 M4 9a9 9 0 1 1 0 7 M12 7v5l4 2',
  lock: 'M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3',
  refresh: 'M20 4v6h-6 M20 10a8 8 0 0 0-15-2 M4 20v-6h6 M4 14a8 8 0 0 0 15 2',
  total: 'M2 12h5l3-9 4 18 3-9h5',
  blocked: 'M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18 M6 6l12 12',
  cached: 'M14 2 4 14h7l-1 8 10-12h-7z',
}

function svg(tag, attrs) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag)
  for (const [key, value] of Object.entries(attrs)) {
    node.setAttribute(key, value)
  }
  return node
}

function icon(name) {
  const image = svg('svg', { viewBox: '0 0 24 24', class: 'icon', 'aria-hidden': 'true' })
  image.append(svg('path', { d: paths[name] }))
  return image
}

$('lock').prepend(icon('lock'))

// ---------- Session ----------

// Keep tokens in memory until lock or reload.
let session = null

const loading = () => ({ status: 'loading', data: null, error: '' })

function startSession(api, config) {
  const current = {
    api,
    store: createStore(api, config, () => session === current && render()),
    stats: loading(),
    lists: loading(),
    history: loading(),
    filter: { text: '', decision: '', profileId: '' },
    cursors: [undefined],
    log: loading(),
    deviceTotals: loading(),
  }
  session = current
  $('login').hidden = true
  $('app').hidden = false
  navigate()
}

function lock(message = '') {
  if (!session) {
    return
  }
  session.api.close()
  session = null
  closeDialog()
  $('view').replaceChildren()
  $('nav').replaceChildren()
  $('toast').textContent = ''
  $('app').hidden = true
  $('login').hidden = false
  $('login-error').textContent = message
  document.title = 'Orange Hole'
  $('admin-token').focus()
}

/** Lock the dashboard when the server rejects a session token. */
function explain(error) {
  if (error instanceof ApiError && error.status === 401) {
    lock('This token is no longer valid. Sign in again.')
    return ''
  }
  if (error instanceof ApiError || error instanceof ChangeError) {
    return error.message
  }
  return 'Something went wrong. Reload the dashboard and try again.'
}

async function load(key) {
  const current = session
  const slot = { status: 'loading', data: current[key].data, error: '' }
  current[key] = slot
  render()
  try {
    if (key === 'log') {
      const page = await current.api.search({ ...current.filter, cursor: current.cursors.at(-1) })
      slot.data = page.entries
      slot.cursor = page.cursor
    } else if (key === 'deviceTotals') {
      slot.data = await current.api.deviceTotals()
    } else {
      slot.data = await (key === 'lists'
        ? current.api.getLists()
        : key === 'stats'
          ? current.api.getStats()
          : current.api.getHistory())
    }
    slot.status = 'ready'
  } catch (error) {
    if (session !== current) {
      return
    }
    slot.status = 'error'
    slot.error = explain(error)
  }
  if (session === current && current[key] === slot) {
    render()
  }
}

/** Save an inline change and report whether it succeeded. */
async function save(change, { message, optimistic = false, errorId } = {}) {
  const current = session
  const showError = (text) => {
    if (errorId && $(errorId)) {
      $(errorId).textContent = text
    } else if (text) {
      toast(text)
    }
  }
  showError('')
  try {
    const saving = current.store.update(change, { optimistic })
    if (optimistic) {
      render()
    }
    await saving
    if (session !== current) {
      return false
    }
    if (message) {
      toast(message)
    }
    return true
  } catch (error) {
    if (session === current) {
      showError(explain(error))
    }
    return false
  }
}

let toastTimer
function toast(text) {
  clearTimeout(toastTimer)
  $('toast').textContent = text
  toastTimer = setTimeout(
    () => {
      $('toast').textContent = ''
    },
    5000 + text.length * 30,
  )
}

async function copy(text, input) {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    input?.select()
    return false
  }
}

function copyButton(text, inputId, label = 'Copy') {
  return h(
    'button',
    {
      type: 'button',
      class: 'button',
      onclick: async (event) => {
        const button = event.currentTarget
        button.textContent = (await copy(text, $(inputId))) ? 'Copied' : 'Selected. Press Ctrl+C to copy.'
        setTimeout(() => {
          button.textContent = label
        }, 2500)
      },
    },
    label,
  )
}

const secretField = (id, label, value) =>
  h(
    'div',
    { class: 'secret' },
    h(
      'div',
      { class: 'field' },
      h('label', { for: id }, label),
      h('input', { id, class: 'mono', value, readonly: true, autocomplete: 'off', spellcheck: 'false' }),
    ),
    copyButton(value, id),
  )

// ---------- Dialogs ----------

const dialog = $('dialog')
let mustConfirmClose = false
let openerId = ''

function closeDialog() {
  mustConfirmClose = false
  dialog.removeAttribute('closedby')
  const wasOpen = dialog.open
  if (wasOpen) {
    dialog.close()
  }
  dialog.replaceChildren() // Remove any displayed token from the DOM.
  // The opener may have been replaced during a render.
  if (wasOpen && session && document.activeElement === document.body) {
    ;($(openerId) ?? $('view')).focus({ preventScroll: true })
  }
}
dialog.addEventListener('close', () => {
  if (dialog.open) {
    return
  } // A new dialog has already opened.
  if (mustConfirmClose) {
    dialog.showModal()
  } else {
    dialog.replaceChildren()
  }
})
dialog.addEventListener('cancel', (event) => {
  if (mustConfirmClose) {
    event.preventDefault()
  }
})

/** Returning a message from onsubmit keeps the form open. */
function openDialog({ title, body, submit, danger, onsubmit }) {
  openerId = document.activeElement?.id || ''
  const error = h('p', { class: 'error', role: 'alert' })
  const button = h('button', { class: `button ${danger ? 'danger' : 'primary'}` }, submit)
  const form = h(
    'form',
    {
      novalidate: true,
      autocomplete: 'off',
      onsubmit: async (event) => {
        event.preventDefault()
        if (button.disabled) {
          return
        }
        const current = session
        error.textContent = ''
        button.disabled = true
        try {
          await onsubmit()
          if (form.isConnected) {
            closeDialog()
          }
        } catch (error_) {
          if (session === current) {
            error.textContent = explain(error_)
          }
        } finally {
          button.disabled = false
        }
      },
    },
    h('h2', { id: 'dialog-title' }, title),
    body,
    error,
    h(
      'div',
      { class: 'actions' },
      h('button', { type: 'button', class: 'button', onclick: closeDialog }, 'Cancel'),
      button,
    ),
  )
  dialog.replaceChildren(form)
  dialog.showModal()
  form.querySelector('input, select')?.focus()
}

function requireName(id) {
  const name = $(id).value.trim()
  if (!name) {
    throw new ChangeError('Enter a name to continue.')
  }
  return name
}

const nameField = (id, value = '', placeholder) =>
  h(
    'div',
    { class: 'field' },
    h('label', { for: id }, 'Name'),
    h('input', { id, value, placeholder, maxlength: '64', autocomplete: 'off' }),
  )

const profileOptions = (config) => config.profiles.map((p) => h('option', { value: p.id }, p.name))

const profileField = (id, config, value) =>
  h(
    'div',
    { class: 'field' },
    h('label', { for: id }, 'Profile'),
    h('select', { id, value: value ?? config.profiles[0]?.id }, profileOptions(config)),
  )

function newProfileDialog() {
  openDialog({
    title: 'New profile',
    submit: 'Create profile',
    body: [
      nameField('new-profile-name', '', 'Kids'),
      h(
        'p',
        { class: 'hint' },
        'Ads and trackers are blocked by default. You can customize the filters next.',
      ),
    ],
    onsubmit: async () => {
      const profile = newProfile(requireName('new-profile-name'))
      const { store } = session
      await store.update((config) => addProfile(config, profile))
      toast('Profile created.')
      location.hash = `#/profiles/${profile.id}`
    },
  })
}

function newDeviceDialog() {
  const { config } = session.store
  if (!config.profiles.length) {
    return newProfileDialog()
  }
  openDialog({
    title: 'New device',
    submit: 'Create and generate token',
    body: [
      nameField('new-device-name', '', 'Living room laptop'),
      profileField('new-device-profile', config),
      h('p', { class: 'hint' }, 'You’ll see the token just once after saving.'),
    ],
    onsubmit: async () => {
      const current = session
      const name = requireName('new-device-name')
      const profileId = $('new-device-profile').value
      const token = randomToken()
      const device = { id: newId(), name, profileId, tokenHash: await sha256Hex(token) }
      await current.store.update((config) => addDevice(config, device))
      if (session === current) {
        showToken(name, token)
      }
    },
  })
}

function rotateDialog(device) {
  openDialog({
    title: `Rotate the token for ${device.name}?`,
    submit: 'Rotate token',
    body: h(
      'p',
      {},
      'The current token will stop working. Update the device with the new token to reconnect.',
    ),
    onsubmit: async () => {
      const current = session
      const token = randomToken()
      const tokenHash = await sha256Hex(token)
      await current.store.update((config) => {
        getDevice(config, device.id).tokenHash = tokenHash
      })
      if (session === current) {
        showToken(device.name, token)
      }
    },
  })
}

function showToken(name, token) {
  closeDialog()
  dialog.replaceChildren(
    h(
      'div',
      { class: 'stack' },
      h('h2', { id: 'dialog-title' }, `Token for ${name}`),
      h(
        'p',
        {},
        'Copy this token now. Only its SHA-256 hash is stored, so you won’t be able to see it again.',
      ),
      secretField('device-token', 'Token', token),
      secretField('device-header', 'HTTP header', `Authorization: Bearer ${token}`),
      secretField('device-url', 'DoH endpoint', dohUrl()),
      h('p', { class: 'hint' }, 'Allow up to 10 seconds for the new token to take effect.'),
      h(
        'div',
        { class: 'actions' },
        h('button', { type: 'button', class: 'button primary', onclick: closeDialog }, 'I saved the token'),
      ),
    ),
  )
  mustConfirmClose = true
  dialog.setAttribute('closedby', 'none') // The handlers above cover older browsers.
  dialog.showModal()
  dialog.querySelector('button').focus()
  $('device-token').scrollLeft = 0 // Reset the scroll position after autofocus.
}

const dohUrl = () => `${location.origin}/dns-query`

function renameDialog({ title, name, change }) {
  openDialog({
    title,
    submit: 'Save',
    body: nameField('rename', name),
    onsubmit: async () => {
      const value = requireName('rename')
      await session.store.update((config) => change(config, value))
      toast('Name saved.')
    },
  })
}

function confirmDialog({ title, text, submit, run, message }) {
  openDialog({
    title,
    submit,
    danger: true,
    body: h('p', {}, text),
    onsubmit: async () => {
      await run()
      toast(message)
    },
  })
}

// ---------- Views ----------

const head = (title, description, actions, back) =>
  h(
    'div',
    { class: 'head' },
    h(
      'div',
      {},
      back,
      h('h1', { id: 'title', tabindex: '-1' }, title),
      description && h('p', { class: 'muted' }, description),
    ),
    actions && h('div', { class: 'actions' }, actions),
  )

const failure = (slot, key) =>
  h(
    'div',
    { class: 'empty' },
    h('p', { class: 'error' }, slot.error),
    h('button', { id: `retry-${key}`, class: 'button', onclick: () => load(key) }, 'Try again'),
  )

const refreshButton = (keys) => {
  const busy = keys.some((key) => session[key].status === 'loading')
  return h(
    'button',
    { id: 'refresh', class: 'button', 'aria-busy': String(busy), onclick: () => keys.forEach(load) },
    icon('refresh'),
    busy ? 'Refreshing…' : 'Refresh',
  )
}

const decisionTag = (decision) =>
  h('span', { class: `tag ${decision in DECISIONS ? decision : ''}` }, DECISIONS[decision] ?? decision)
const profileName = (config, id) => config.profiles.find((p) => p.id === id)?.name ?? 'Deleted profile'

function onboarding(config) {
  const { data } = session.stats
  const steps = [
    {
      done: config.profiles.length > 0,
      title: 'Choose a profile',
      text: 'Profiles control filters and local DNS records.',
      action: h(
        'button',
        { id: 'step-profile', class: 'button', onclick: newProfileDialog },
        'Create profile',
      ),
    },
    {
      done: config.devices.length + config.clients.length > 0,
      title: 'Connect a client',
      text: 'Add a device for DNS over HTTPS or authorize an IP for UDP and TCP.',
      action: h(
        'div',
        { class: 'actions' },
        h('a', { class: 'button', href: '#/devices' }, 'Add device'),
        h('a', { class: 'button', href: '#/ips' }, 'Allow IP'),
      ),
    },
    {
      done: Boolean(data) && summarize(data).total > 0,
      title: 'Send your first query',
      text: 'Send a DNS query from a configured client, then refresh this page.',
    },
  ]
  if (!data || steps.every((step) => step.done)) {
    return null
  }
  return h(
    'section',
    { class: 'panel', 'aria-labelledby': 'start-title' },
    h('h2', { id: 'start-title' }, 'Get started'),
    h(
      'ol',
      { class: 'steps' },
      steps.map((step, index) =>
        h(
          'li',
          { class: step.done && 'done' },
          h('span', { class: 'step-mark', 'aria-hidden': 'true' }, step.done ? '✓' : String(index + 1)),
          h(
            'div',
            {},
            h('h3', {}, step.title, step.done && h('span', { class: 'sr' }, ' (complete)')),
            !step.done && h('p', { class: 'muted small' }, step.text),
          ),
          !step.done && step.action,
        ),
      ),
    ),
  )
}

function metrics() {
  const stats = session.stats.data
  if (!stats) {
    return null
  }
  const { total, rows } = summarize(stats)
  const tiles = [
    ['total', 'Total queries', total, 'Since setup'],
    ...rows
      .filter(({ key }) => ['blocked', 'cached'].includes(key))
      .map(({ key, count, share }) => [
        key,
        key === 'blocked' ? 'Blocked' : 'Cache hits',
        count,
        total ? percent.format(share) + ' of queries' : 'No queries yet',
      ]),
  ]
  return h(
    'div',
    { class: 'metrics' },
    tiles.map(([key, label, value, detail]) =>
      h(
        'section',
        { class: 'panel metric ' + key },
        h('h2', {}, label),
        icon(key),
        h('strong', {}, number.format(value)),
        h('small', {}, detail),
      ),
    ),
  )
}

function statsPanel() {
  const slot = session.stats
  const section = (...content) =>
    h(
      'section',
      { class: 'panel breakdown', 'aria-labelledby': 'stats-title' },
      h('h2', { id: 'stats-title' }, 'Query breakdown'),
      content,
    )
  if (!slot.data) {
    return section(slot.status === 'error' ? failure(slot, 'stats') : h('p', { class: 'muted' }, 'Loading…'))
  }
  const { total, rows } = summarize(slot.data)
  const ring = svg('svg', { viewBox: '0 0 120 120', 'aria-hidden': 'true' })
  let offset = 0
  for (const row of rows) {
    if (!row.count) {
      continue
    }
    const length = row.share * 100
    ring.append(
      svg('circle', {
        cx: 60,
        cy: 60,
        r: 53,
        pathLength: 100,
        class: row.key,
        'stroke-dasharray': [length, 100].join(' '),
        'stroke-dashoffset': -offset,
      }),
    )
    offset += length
  }
  return section(
    slot.status === 'error' && failure(slot, 'stats'),
    h(
      'div',
      { class: 'ring' },
      ring,
      h('strong', {}, total ? percent.format(rows.find((row) => row.key === 'blocked').share) : '—'),
      h('span', {}, total ? 'Blocked' : 'No queries'),
    ),
    h(
      'dl',
      { class: 'legend' },
      rows.map((row) =>
        h(
          'div',
          { class: row.key },
          h('dt', {}, row.label),
          h('dd', {}, number.format(row.count)),
          h('dd', {}, percent.format(row.share)),
        ),
      ),
    ),
  )
}

function recentPanel(config) {
  const slot = session.history
  let content
  if (config.historyHours === 0) {
    content = h(
      'div',
      { class: 'empty' },
      h('p', { class: 'muted' }, 'Query logging is off. Only aggregate counts are saved.'),
      h('a', { href: '#/history' }, 'Manage query logging'),
    )
  } else if (slot.status === 'error') {
    content = failure(slot, 'history')
  } else if (!slot.data) {
    content = h('p', { class: 'muted' }, 'Loading…')
  } else if (!slot.data.length) {
    content = h('p', { class: 'muted' }, 'No queries in the selected retention period.')
  } else {
    content = h(
      'ul',
      { class: 'feed' },
      slot.data
        .slice(0, 6)
        .map((entry) =>
          h(
            'li',
            {},
            h('span', { class: 'mono' }, entry.name),
            decisionTag(entry.decision),
            h(
              'span',
              { class: 'muted small' },
              `${dateTime.format(entry.time)} · ${profileName(config, entry.profileId)}`,
            ),
          ),
        ),
    )
  }
  return h(
    'section',
    { class: 'panel', 'aria-labelledby': 'recent-title' },
    h(
      'div',
      { class: 'panel-head' },
      h('h2', { id: 'recent-title' }, 'Recent queries'),
      config.historyHours > 0 && h('a', { href: '#/history' }, 'View all →'),
    ),
    content,
  )
}

const overviewView = (config) => [
  head('Overview', 'DNS activity across all profiles.', refreshButton(['stats', 'history'])),
  onboarding(config),
  metrics(),
  h('div', { class: 'columns activity' }, statsPanel(), recentPanel(config)),
]

const field = (label, control) =>
  h('div', { class: 'field' }, h('label', { for: control.id }, label), control)
const choice = (id, label, values, value, props = {}) =>
  field(
    label,
    h(
      'select',
      { id, value, ...props },
      values.map(([key, text]) => h('option', { value: key }, text)),
    ),
  )
const submitButton = (id, label) => h('button', { id, class: 'button primary' }, label)
const note = (text) => h('p', { class: 'muted small' }, text)
const providers = [
  ['cloudflare', 'Cloudflare'],
  ['google', 'Google'],
  ['quad9', 'Quad9'],
  ['adguard', 'AdGuard DNS'],
]
const patternKinds = [
  ['blockExact', 'Block exact'],
  ['allowExact', 'Allow exact'],
  ['blockRegex', 'Block regex'],
  ['allowRegex', 'Allow regex'],
]

function resolverPanel(profile) {
  const paused = profile.pauseUntil > Date.now()
  return h(
    'section',
    { class: 'panel stack' },
    h(
      'div',
      { class: 'panel-head' },
      h('h2', {}, 'DNS settings'),
      paused
        ? h('strong', { class: 'pause-note' }, 'Paused until ' + dateTime.format(profile.pauseUntil))
        : null,
    ),
    h(
      'form',
      {
        class: 'form-row',
        onsubmit: async (event) => {
          event.preventDefault()
          const upstream = $('primary').value
          const fallback = $('fallback').value
          const mode = $('mode').value
          await save(
            (next) =>
              Object.assign(getProfile(next, profile.id), {
                upstream,
                fallback: fallback || undefined,
                mode,
              }),
            { message: 'DNS settings saved.' },
          )
        },
      },
      choice('primary', 'Primary DNS', providers, profile.upstream ?? 'cloudflare'),
      choice('fallback', 'Fallback DNS', [['', 'Off'], ...providers], profile.fallback ?? ''),
      choice(
        'mode',
        'Blocked response',
        [
          ['nxdomain', 'NXDOMAIN'],
          ['zero', '0.0.0.0 / ::'],
          ['nodata', 'NODATA'],
        ],
        profile.mode ?? 'nxdomain',
      ),
      submitButton('save-dns', 'Save DNS'),
    ),
    note(
      'External queries use DNS over HTTPS. A fallback receives the query if the primary fails. Providers may apply their own filtering.',
    ),
    h(
      'form',
      {
        class: 'form-row pause-row',
        onsubmit: (event) => {
          event.preventDefault()
          const pauseUntil = paused ? 0 : Date.now() + Number($('duration').value) * 1000
          void save(
            (next) => {
              getProfile(next, profile.id).pauseUntil = pauseUntil
            },
            { message: paused ? 'Blocking resumed.' : 'Blocking paused for this profile.' },
          )
        },
      },
      paused
        ? note('Local records and access checks remain active.')
        : choice(
            'duration',
            'Pause filters for',
            [
              ['30', '30 seconds'],
              ['300', '5 minutes'],
              ['900', '15 minutes'],
              ['3600', '1 hour'],
            ],
            '300',
          ),
      h('button', { id: 'pause', class: 'button' }, paused ? 'Resume blocking' : 'Pause blocking'),
    ),
  )
}

function advancedRules(profile) {
  return h(
    'section',
    { class: 'panel stack' },
    h('h2', {}, 'Exact & regex rules'),
    note(
      'Exact rules match one name. RE2 expressions search lowercase domains. Use ^ and $ to anchor a match. Allow rules win.',
    ),
    h(
      'form',
      {
        class: 'form-row',
        onsubmit: async (event) => {
          event.preventDefault()
          const key = $('pattern-kind').value
          const raw = $('pattern').value.trim()
          const rule = key.endsWith('Exact') ? historyDomain(raw.toLowerCase().replace(/\.$/, '')) : raw
          if (!rule) {
            toast('Enter a valid rule.')
            return
          }
          if (
            await save(
              (next) => {
                const item = getProfile(next, profile.id)
                const other = key.startsWith('allow')
                  ? key.replace('allow', 'block')
                  : key.replace('block', 'allow')
                item[key] = [...new Set([...(item[key] ?? []), rule])]
                item[other] = item[other]?.filter((value) => value !== rule)
              },
              { message: 'Rule added.' },
            )
          ) {
            if ($('pattern')) {
              $('pattern').value = ''
            }
          }
        },
      },
      choice('pattern-kind', 'Action', patternKinds, 'blockExact', { 'data-keep': true }),
      field(
        'Domain or expression',
        h('input', {
          id: 'pattern',
          class: 'mono',
          placeholder: 'ads.example.org',
          required: true,
          'data-keep': true,
          spellcheck: 'false',
        }),
      ),
      submitButton('add-pattern', 'Add rule'),
    ),
    patternKinds.map(
      ([key, label]) =>
        Boolean(profile[key]?.length) &&
        h(
          'div',
          { class: 'rule-group' },
          h('strong', {}, label),
          h(
            'div',
            { class: 'chips' },
            profile[key].slice(0, 500).map((rule) =>
              h(
                'button',
                {
                  class: 'button small mono',
                  'aria-label': 'Remove ' + rule,
                  onclick: () =>
                    save((next) => {
                      const target = getProfile(next, profile.id)
                      target[key] = target[key]?.filter((text) => text !== rule)
                    }),
                },
                rule + ' ×',
              ),
            ),
          ),
          profile[key].length > 500 && bulkRemove(profile, key),
        ),
    ),
  )
}

function addList() {
  const current = session
  openDialog({
    title: 'Add a blocklist',
    submit: 'Add list',
    body: [
      nameField('list-title'),
      field(
        'Public HTTPS file',
        h('input', { id: 'list-url', type: 'url', maxlength: 512, spellcheck: 'false' }),
      ),
      note(
        'Use a domain, hosts or simple ||domain^ file from raw.githubusercontent.com, gist.githubusercontent.com, cdn.jsdelivr.net, gitlab.com, big.oisd.nl, small.oisd.nl, hosts.oisd.nl, adaway.org or someonewhocares.org. No redirects or query strings.',
      ),
      note('The list will be available to every profile. Enable it to start filtering.'),
    ],
    onsubmit: async () => {
      const list = {
        id: 'custom-' + newId(),
        title: requireName('list-title'),
        url: $('list-url').value.trim(),
      }
      await current.store.update((next) => {
        next.customLists = [...(next.customLists ?? []), list]
      })
      if (session === current) {
        await load('lists')
      }
    },
  })
}

function deleteList(item) {
  const current = session
  confirmDialog({
    title: 'Remove ' + item.title + '?',
    text: 'This removes the list from all profiles and deletes its downloaded copy.',
    submit: 'Remove list',
    message: 'List removed.',
    run: async () => {
      await current.store.update((next) => {
        next.customLists = next.customLists?.filter((row) => row.id !== item.id)
        for (const profile of next.profiles) {
          profile.sources = profile.sources?.filter((id) => id !== item.id)
        }
      })
      if (session === current) {
        await load('lists')
      }
    },
  })
}

function lookupPanel(config) {
  const result = h('div', { role: 'status', class: 'lookup-result' })
  const button = submitButton('lookup-submit', 'Look up')
  return h(
    'section',
    { class: 'panel stack' },
    h('h2', {}, 'DNS lookup'),
    note(
      'Test the current rules and inspect CNAMEs. Allowed names may reach your DNS provider. Tests stay out of the query log and totals.',
    ),
    h(
      'form',
      {
        class: 'form-row',
        onsubmit: async (event) => {
          event.preventDefault()
          const current = session
          const name = historyDomain($('lookup-name').value.trim().toLowerCase().replace(/\.$/, ''))
          if (!name) {
            result.textContent = 'Enter a domain name.'
            return
          }
          const profileId = $('lookup-profile').value
          const type = Number($('lookup-type').value)
          button.disabled = true
          result.textContent = 'Looking up…'
          try {
            const data = await current.api.lookup({ profileId, name, type })
            const status =
              ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'][data.rcode] ??
              'RCODE ' + data.rcode
            result.replaceChildren(
              h(
                'div',
                { class: 'actions' },
                decisionTag(data.decision),
                h('strong', { class: 'mono' }, name),
                status,
              ),
              note(
                [data.reason ?? 'Local zone', data.source, data.rule, data.provider]
                  .filter(Boolean)
                  .join(' · '),
              ),
              ...[
                data.aliases?.length && 'CNAME → ' + data.aliases.join(' → '),
                data.matchedName && 'Matched ' + data.matchedName,
                data.addresses.join(', '),
              ].flatMap((value) => (value ? [h('p', { class: 'mono' }, value)] : [])),
            )
          } catch (error) {
            if (session === current) {
              result.textContent = explain(error)
            }
          } finally {
            button.disabled = false
          }
        },
      },
      profileField('lookup-profile', config, config.profiles[0]?.id),
      field(
        'Domain',
        h('input', {
          id: 'lookup-name',
          class: 'mono',
          placeholder: 'ads.example.org',
          spellcheck: 'false',
          required: true,
        }),
      ),
      choice(
        'lookup-type',
        'Type',
        [
          ['1', 'A'],
          ['28', 'AAAA'],
          ['5', 'CNAME'],
        ],
        '1',
      ),
      button,
    ),
    result,
  )
}

function backupPanel(config) {
  const current = session
  return h(
    'section',
    { class: 'panel stack' },
    h('h2', {}, 'Settings backup'),
    note(
      'Includes profiles, rules, list URLs, allowed IPs and device token hashes. Keep the file private. Admin credentials, raw tokens, pauses, statistics, query logs and downloaded lists are excluded.',
    ),
    h(
      'div',
      { class: 'actions' },
      h(
        'button',
        {
          id: 'export',
          class: 'button',
          onclick: async () => {
            try {
              const data = backup(await current.api.getConfig())
              if (current !== session) {
                return
              }
              const url = URL.createObjectURL(new Blob([data], { type: 'application/json' }))
              h('a', { href: url, download: 'orange-hole.json' }).click()
              setTimeout(() => URL.revokeObjectURL(url), 10_000)
            } catch (error) {
              if (session === current) {
                toast(explain(error))
              }
            }
          },
        },
        'Export settings',
      ),
      h(
        'button',
        {
          id: 'import',
          class: 'button',
          onclick: () => {
            const file = h('input', { type: 'file', accept: '.json', id: 'backup-file' })
            openDialog({
              title: 'Replace settings?',
              submit: 'Replace settings',
              danger: true,
              body: [
                field('Settings backup', file),
                note(
                  'Only restore trusted backups. This replaces all profiles and access, can reactivate revoked devices and may change logging or delete history. Refresh subscribed lists after importing.',
                ),
              ],
              onsubmit: async () => {
                const input = file.files[0]
                if (!input || input.size > 2 * 1024 * 1024) {
                  throw new ChangeError('Choose a JSON backup under 2 MB.')
                }
                const contents = await input.text()
                await current.store.update((next) => restore(next, contents, config.revision))
                if (session === current) {
                  current.history = loading()
                  current.log = loading()
                  current.deviceTotals = loading()
                  current.lists = loading()
                  toast('Settings restored. Check your list downloads in Profiles.')
                }
              },
            })
          },
        },
        'Import settings',
      ),
    ),
  )
}

function devicePanel(config) {
  const slot = session.deviceTotals
  return h(
    'section',
    { class: 'panel stack' },
    h(
      'label',
      { class: 'switch' },
      h(
        'span',
        {},
        h('strong', {}, 'Device statistics'),
        h(
          'span',
          { class: 'muted small' },
          'Count DoH queries per device without saving domains. Turning this off deletes these counters.',
        ),
      ),
      h('input', {
        id: 'device-stats',
        type: 'checkbox',
        role: 'switch',
        checked: config.deviceStats,
        onchange: async (event) => {
          const checked = event.currentTarget.checked
          const current = session
          if (
            (await save((next) => {
              next.deviceStats = checked
            })) &&
            session === current
          ) {
            await load('deviceTotals')
          }
        },
      }),
    ),
    config.deviceStats && [
      refreshButton(['deviceTotals']),
      slot.status === 'error'
        ? failure(slot, 'deviceTotals')
        : table(
            ['Device', 'Queries', 'Blocked', 'Errors'],
            config.devices.map((device) => {
              const row = slot.data?.find((item) => item.device === device.id)
              return h(
                'tr',
                {},
                cell('Device', device.name),
                cell('Queries', number.format(row?.total ?? 0)),
                cell('Blocked', number.format(row?.blocked ?? 0)),
                cell('Errors', number.format(row?.errors ?? 0)),
              )
            }),
          ),
    ],
  )
}

function toolsView(config) {
  return [
    head('Tools', 'Check a domain or transfer your configuration.'),
    config.profiles.length > 0 && lookupPanel(config),
    backupPanel(config),
  ]
}

const FILTERS = [
  ['ads', 'Ads', 'Known advertising networks.'],
  ['trackers', 'Trackers', 'Analytics and profiling services.'],
  ['parental', 'Parental controls', 'Adult content and gambling sites.'],
]

const profilesView = (config) => [
  head(
    'Profiles',
    'Choose filters, domain rules and local DNS records for each group of devices.',
    h('button', { id: 'new-profile', class: 'button primary', onclick: newProfileDialog }, 'New profile'),
  ),
  config.profiles.length
    ? h(
        'ul',
        { class: 'profile-list' },
        config.profiles.map((profile) => {
          const use = profileUse(config, profile.id)
          const filters = FILTERS.flatMap(([key, label]) => (profile[key] ? [label] : []))
          if (profile.sources?.length) {
            filters.push(plural(profile.sources.length, 'community list', 'community lists'))
          }
          const rules =
            profile.allow.length +
            profile.block.length +
            patternKinds.reduce((count, [key]) => count + (profile[key]?.length ?? 0), 0)
          return h(
            'li',
            {},
            h(
              'a',
              { class: 'panel profile-card', href: `#/profiles/${profile.id}` },
              h('h2', {}, profile.name),
              h(
                'p',
                {},
                profile.pauseUntil > Date.now()
                  ? 'Paused until ' + dateTime.format(profile.pauseUntil)
                  : filters.length
                    ? `Blocking ${filters.join(', ').toLowerCase()}`
                    : 'No filters enabled',
              ),
              h(
                'p',
                { class: 'muted small' },
                `${plural(rules, 'rule', 'rules')} · ${plural(profile.records.length, 'local record', 'local records')}`,
              ),
              h(
                'p',
                { class: 'muted small' },
                `${plural(use.devices, 'device', 'devices')} · ${plural(use.clients, 'IP', 'IPs')}`,
              ),
            ),
          )
        }),
      )
    : h(
        'div',
        { class: 'panel empty' },
        h('p', {}, 'Create a profile before adding devices or authorizing IP addresses.'),
      ),
]

function rulesPanel(profile, list) {
  const allow = list === 'allow'
  const inputId = `${list}-input`
  const errorId = `${list}-error`
  return h(
    'section',
    { class: 'panel', 'aria-labelledby': `${list}-title` },
    h(
      'div',
      { class: 'panel-head' },
      h('h2', { id: `${list}-title` }, allow ? 'Always allow' : 'Always block'),
      h('span', { class: 'muted small' }, plural(profile[list].length, 'domain', 'domains')),
    ),
    h(
      'p',
      { class: 'muted small' },
      allow
        ? 'Allow these domains and their subdomains, even when a filter or block rule matches.'
        : 'Block these domains and all their subdomains.',
    ),
    h(
      'form',
      {
        class: 'stack',
        novalidate: true,
        onsubmit: async (event) => {
          event.preventDefault()
          const input = $(inputId)
          const text = input.value
          const { valid, invalid } = parseDomains(text)
          if (!valid.length || invalid.length) {
            $(errorId).textContent = invalid.length
              ? `Check these entries: ${invalid.slice(0, 5).join(', ')}${invalid.length > 5 ? ` and ${invalid.length - 5} more` : ''}.`
              : 'Enter at least one domain, such as example.com.'
            input.focus()
            return
          }
          input.value = ''
          const saved = await save((config) => addRules(config, profile.id, list, valid), {
            errorId,
            message:
              valid.length === 1 ? `Added ${valid[0]}.` : `Added ${number.format(valid.length)} domains.`,
          })
          if (!saved && $(inputId) && !$(inputId).value) {
            $(inputId).value = text
          }
        },
      },
      h(
        'div',
        { class: 'field' },
        h('label', { for: inputId }, allow ? 'Domains to allow' : 'Domains to block'),
        h('textarea', {
          id: inputId,
          'data-keep': true,
          rows: '2',
          placeholder: 'example.com',
          spellcheck: 'false',
          autocapitalize: 'off',
          'aria-describedby': `${errorId} ${list}-hint`,
        }),
        h(
          'p',
          { class: 'hint', id: `${list}-hint` },
          'One domain per line. You can also paste a hosts file.',
        ),
      ),
      h('p', { class: 'error', role: 'alert', id: errorId }),
      h('div', {}, h('button', { id: `${list}-submit`, class: 'button' }, allow ? 'Allow' : 'Block')),
    ),
    profile[list].length > 0 &&
      h(
        'ul',
        { class: 'chips' },
        profile[list].slice(0, 500).map((domain) =>
          h(
            'li',
            {},
            h('span', { class: 'mono' }, domain),
            h(
              'button',
              {
                type: 'button',
                'aria-label': `Remove ${domain}`,
                title: 'Remove',
                onclick: () =>
                  save(
                    (config) => {
                      const target = getProfile(config, profile.id)
                      target[list] = target[list].filter((item) => item !== domain)
                    },
                    { optimistic: true, message: `Removed ${domain}.` },
                  ),
              },
              '×',
            ),
          ),
        ),
      ),
    profile[list].length > 500 && bulkRemove(profile, list),
  )
}

// Render at most 500 chips and allow removal by name.
const bulkRemove = (profile, list) =>
  h(
    'form',
    {
      class: 'form-row',
      novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault()
        const domain = normalizeDomain($(`${list}-remove`).value)
        if (!domain || !profile[list].includes(domain)) {
          return toast('This domain is not on the list.')
        }
        $(`${list}-remove`).value = ''
        await save(
          (config) => {
            const target = getProfile(config, profile.id)
            target[list] = target[list].filter((item) => item !== domain)
          },
          { message: `Removed ${domain}.` },
        )
      },
    },
    h(
      'div',
      { class: 'field' },
      h(
        'label',
        { for: `${list}-remove` },
        `Showing 500 of ${number.format(profile[list].length)}. Remove by name`,
      ),
      h('input', {
        id: `${list}-remove`,
        'data-keep': true,
        class: 'mono',
        spellcheck: 'false',
        autocapitalize: 'off',
      }),
    ),
    h('button', { class: 'button' }, 'Remove'),
  )

const cell = (label, ...content) => h('td', { 'data-label': label }, content)
const table = (headers, rows) =>
  h(
    'table',
    {},
    h(
      'thead',
      {},
      h(
        'tr',
        {},
        headers.map((text) => h('th', { scope: 'col' }, text || h('span', { class: 'sr' }, 'Actions'))),
      ),
    ),
    h('tbody', {}, rows),
  )

function recordsPanel(profile) {
  return h(
    'section',
    { class: 'panel', 'aria-labelledby': 'records-title' },
    h('h2', { id: 'records-title' }, 'Local records'),
    h(
      'p',
      { class: 'muted small' },
      'Answer exact names on your network without contacting an upstream resolver. CNAME aliases must point to another local record.',
    ),
    h(
      'form',
      {
        class: 'form-row',
        novalidate: true,
        onsubmit: async (event) => {
          event.preventDefault()
          const fields = ['record-name', 'record-value']
          const record = {
            name: $('record-name').value,
            type: $('record-type').value,
            value: $('record-value').value,
          }
          if (
            await save((config) => addRecord(config, profile.id, record), {
              errorId: 'record-error',
              message: 'Record added.',
            })
          ) {
            fields.forEach((id) => {
              if ($(id)) {
                $(id).value = ''
              }
            })
            $('record-name')?.focus()
          }
        },
      },
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'record-name' }, 'Name'),
        h('input', {
          id: 'record-name',
          'data-keep': true,
          class: 'mono',
          placeholder: 'nas.home.arpa',
          spellcheck: 'false',
          autocapitalize: 'off',
          autocomplete: 'off',
        }),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'record-type' }, 'Type'),
        h(
          'select',
          { id: 'record-type', 'data-keep': true },
          h('option', { value: 'A' }, 'A (IPv4)'),
          h('option', { value: 'AAAA' }, 'AAAA (IPv6)'),
          h('option', { value: 'CNAME' }, 'CNAME (alias)'),
        ),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'record-value' }, 'Address or local target'),
        h('input', {
          id: 'record-value',
          'data-keep': true,
          class: 'mono',
          placeholder: '192.168.1.10',
          spellcheck: 'false',
          autocapitalize: 'off',
          autocomplete: 'off',
        }),
      ),
      h('button', { id: 'record-submit', class: 'button' }, 'Add'),
    ),
    h('p', { class: 'error', role: 'alert', id: 'record-error' }),
    profile.records.length > 0 &&
      h(
        'div',
        { class: 'table' },
        table(
          ['Name', 'Type', 'Address', ''],
          profile.records.map((record) =>
            h(
              'tr',
              {},
              cell('Name', h('span', { class: 'mono' }, record.name)),
              cell('Type', record.type),
              cell('Address', h('span', { class: 'mono' }, record.value)),
              h(
                'td',
                { class: 'end' },
                h(
                  'button',
                  {
                    class: 'button quiet small remove',
                    'aria-label': `Remove ${record.type} record for ${record.name}`,
                    onclick: () =>
                      save(
                        (config) => {
                          const target = getProfile(config, profile.id)
                          target.records = target.records.filter(
                            (r) =>
                              r.name !== record.name || r.type !== record.type || r.value !== record.value,
                          )
                        },
                        { optimistic: true, message: 'Record removed.' },
                      ),
                  },
                  'Remove',
                ),
              ),
            ),
          ),
        ),
      ),
  )
}

const descriptions = {
  stevenblack: 'Ads, adware and malware',
  kadhosts: 'Scams, phishing and fake stores, with a focus on Poland',
  hagezi: 'Balanced protection against ads, tracking, telemetry and malware',
}

async function updateLists(profileId, items, enable) {
  const current = session
  if (current.updating) {
    return
  }
  current.updating = true
  current.listsError = ''
  try {
    const ready = []
    for (const item of items) {
      current.fetching = item.id
      render()
      if (!enable || !item.domains || Date.now() - item.checked >= item.hours * 3_600_000) {
        const data = await current.api.refreshList(item.id)
        if (session !== current) {
          return
        }
        current.lists = { status: 'ready', data, error: '' }
      }
      const state = current.lists.data.find((row) => row.id === item.id)
      if (state.domains) {
        ready.push(item.id)
      }
    }
    if (enable && ready.length) {
      await save(
        (next) => {
          const profile = getProfile(next, profileId)
          profile.sources = [...new Set([...(profile.sources ?? []), ...ready])]
        },
        { message: plural(ready.length, 'blocklist enabled.', 'blocklists enabled.') },
      )
    }
  } catch (error) {
    if (session === current) {
      current.listsError = explain(error)
    }
  } finally {
    current.updating = false
    current.fetching = null
    if (session === current) {
      render()
    }
  }
}

function blocklistsPanel(profile) {
  const { lists, updating, fetching, listsError } = session
  const enabled = profile.sources ?? []
  const items = lists.data ?? []
  const pending = items.filter((item) => !enabled.includes(item.id))
  const busy = updating || lists.status === 'loading'
  return h(
    'section',
    { class: 'panel sources', 'aria-labelledby': 'sources-title' },
    h(
      'div',
      { class: 'panel-head' },
      h('h2', { id: 'sources-title' }, 'Community blocklists'),
      h('button', { id: 'new-list', class: 'button small', disabled: busy, onclick: addList }, 'Add URL'),
      items.length > 0 &&
        pending.length === 0 &&
        h(
          'button',
          {
            id: 'update-lists',
            class: 'button small',
            disabled: busy,
            onclick: () => {
              void updateLists(profile.id, items, false)
            },
          },
          icon('refresh'),
          'Update all',
        ),
      pending.length > 0 &&
        h(
          'button',
          {
            id: 'enable-lists',
            class: 'button small',
            disabled: busy,
            onclick: () => {
              void updateLists(profile.id, pending, true)
            },
          },
          'Enable all',
        ),
    ),
    h(
      'p',
      { class: 'muted small' },
      'Enable a list to download it. Active lists refresh automatically and share one copy across profiles. Your allowlist takes priority.',
    ),
    lists.status === 'error' && failure(lists, 'lists'),
    !items.length && busy && h('p', { class: 'muted' }, 'Loading…'),
    listsError && h('p', { class: 'error', role: 'alert' }, listsError),
    items.map((item) => {
      const active = enabled.includes(item.id)
      const working = fetching === item.id || item.busy
      return h(
        'div',
        { class: 'source-row' },
        h(
          'div',
          {},
          h(
            'label',
            { class: 'switch' },
            h(
              'span',
              {},
              h('strong', {}, item.title),
              h(
                'span',
                { class: 'muted small' },
                descriptions[item.id] ??
                  session.store.config.customLists?.find((row) => row.id === item.id)?.url,
              ),
            ),
            h('input', {
              id: 'source-' + item.id,
              type: 'checkbox',
              role: 'switch',
              checked: active,
              disabled: busy || working,
              onchange: (event) => {
                if (event.currentTarget.checked) {
                  void updateLists(profile.id, [item], true)
                } else {
                  void save(
                    (next) => {
                      const target = getProfile(next, profile.id)
                      target.sources = (target.sources ?? []).filter((id) => id !== item.id)
                    },
                    { optimistic: true, message: 'Blocklist disabled.' },
                  )
                }
              },
            }),
          ),
          h(
            'div',
            { class: 'source-info' },
            item.id.startsWith('custom-') &&
              h(
                'button',
                { class: 'button quiet remove small', disabled: busy, onclick: () => deleteList(item) },
                'Remove list',
              ),
            h(
              'span',
              { class: 'muted small' },
              item.domains ? number.format(item.domains) + ' domains' : 'Not downloaded',
            ),
            h('span', { class: 'muted small' }, 'Every ' + item.hours + 'h'),
            item.checked > 0 &&
              h('span', { class: 'muted small' }, 'Checked ' + dateTime.format(item.checked)),
            h(
              'button',
              {
                id: 'refresh-' + item.id,
                class: 'button small',
                disabled: busy || working,
                onclick: () => {
                  void updateLists(profile.id, [item], false)
                },
              },
              icon('refresh'),
              working ? 'Updating…' : item.domains ? 'Update now' : 'Download',
            ),
          ),
          item.busy &&
            h(
              'button',
              {
                class: 'button quiet small',
                onclick: () => {
                  void load('lists')
                },
              },
              'Check status',
            ),
          item.failed &&
            h(
              'p',
              { class: 'error' },
              item.domains
                ? 'Update failed. The last good copy is still available.'
                : 'Download failed. Try again.',
            ),
          active && !item.domains && h('p', { class: 'error' }, 'No rules are active for this list yet.'),
        ),
      )
    }),
  )
}

function profileView(config, id) {
  const back = h('a', { class: 'back', href: '#/profiles' }, '← Profiles')
  const profile = config.profiles.find((p) => p.id === id)
  if (!profile) {
    return [head('Profile not found', 'It may have been deleted in another tab.', null, back)]
  }
  const use = profileUse(config, id)
  return [
    head(
      profile.name,
      use.devices || use.clients
        ? `Used by ${plural(use.devices, 'device', 'devices')} and ${plural(use.clients, 'IP', 'IPs')}.`
        : 'No devices or IP addresses use this profile yet.',
      [
        h(
          'button',
          {
            id: 'rename-profile',
            class: 'button',
            onclick: () =>
              renameDialog({
                title: 'Rename profile',
                name: profile.name,
                change: (next, name) => {
                  getProfile(next, id).name = name
                },
              }),
          },
          'Rename',
        ),
        h(
          'button',
          {
            id: 'remove-profile',
            class: 'button quiet remove',
            onclick: () => {
              const { store } = session
              confirmDialog({
                title: `Delete ${profile.name}?`,
                submit: 'Delete profile',
                message: 'Profile deleted.',
                text: 'This permanently deletes the profile’s rules and local records.',
                run: async () => {
                  await store.update((next) => removeProfile(next, id))
                  location.hash = '#/profiles'
                },
              })
            },
          },
          'Remove',
        ),
      ],
      back,
    ),
    h(
      'section',
      { class: 'panel', 'aria-labelledby': 'filters-title' },
      h('h2', { id: 'filters-title' }, 'Built-in filters'),
      h(
        'p',
        { class: 'muted small' },
        'Start with these small, hand-picked lists. Add your own rules below.',
      ),
      h(
        'div',
        {},
        FILTERS.map(([key, label, text]) =>
          h(
            'label',
            { class: 'switch' },
            h('span', {}, h('strong', {}, label), h('span', { class: 'muted small' }, text)),
            h('input', {
              id: `filter-${key}`,
              type: 'checkbox',
              role: 'switch',
              checked: profile[key],
              onchange: (event) => {
                const value = event.currentTarget.checked
                void save(
                  (next) => {
                    getProfile(next, id)[key] = value
                  },
                  { optimistic: true, message: `${label} ${value ? 'enabled' : 'disabled'}.` },
                )
              },
            }),
          ),
        ),
      ),
    ),
    resolverPanel(profile),
    blocklistsPanel(profile),
    h('div', { class: 'columns' }, rulesPanel(profile, 'block'), rulesPanel(profile, 'allow')),
    advancedRules(profile),
    recordsPanel(profile),
  ]
}

const profileSelect = (config, id, label, value, change) =>
  h(
    'select',
    {
      id,
      value,
      'aria-label': label,
      onchange: (event) => {
        const profileId = event.currentTarget.value
        void save(
          (next) => {
            getProfile(next, profileId)
            change(next).profileId = profileId
          },
          { optimistic: true, message: 'Profile updated.' },
        )
      },
    },
    profileOptions(config),
  )

const devicesView = (config) => [
  head(
    'Devices',
    'Each device uses its own token for DNS over HTTPS (DoH).',
    h('button', { id: 'new-device', class: 'button primary', onclick: newDeviceDialog }, 'New device'),
  ),
  devicePanel(config),
  h(
    'section',
    { class: 'panel', 'aria-label': 'Registered devices' },
    config.devices.length
      ? table(
          ['Name', 'Profile', ''],
          config.devices.map((device) =>
            h(
              'tr',
              {},
              cell('Name', h('strong', {}, device.name)),
              cell(
                'Profile',
                profileSelect(
                  config,
                  `device-${device.id}`,
                  `Profile for ${device.name}`,
                  device.profileId,
                  (next) => getDevice(next, device.id),
                ),
              ),
              h(
                'td',
                { class: 'end' },
                h(
                  'div',
                  { class: 'actions' },
                  h(
                    'button',
                    {
                      class: 'button quiet small',
                      id: `rename-${device.id}`,
                      'aria-label': `Rename ${device.name}`,
                      onclick: () =>
                        renameDialog({
                          title: 'Rename device',
                          name: device.name,
                          change: (next, name) => {
                            getDevice(next, device.id).name = name
                          },
                        }),
                    },
                    'Rename',
                  ),
                  h(
                    'button',
                    {
                      class: 'button quiet small',
                      id: `rotate-${device.id}`,
                      'aria-label': `Rotate token for ${device.name}`,
                      onclick: () => rotateDialog(device),
                    },
                    'Rotate token',
                  ),
                  h(
                    'button',
                    {
                      class: 'button quiet small remove',
                      'aria-label': `Remove ${device.name}`,
                      onclick: () => {
                        const { store } = session
                        confirmDialog({
                          title: `Remove ${device.name}?`,
                          submit: 'Remove device',
                          message: 'Device removed.',
                          text: 'This revokes the token. The device will need a new DNS configuration.',
                          run: () =>
                            store.update((next) => {
                              next.devices = next.devices.filter((d) => d.id !== device.id)
                            }),
                        })
                      },
                    },
                    'Remove',
                  ),
                ),
              ),
            ),
          ),
        )
      : h('div', { class: 'empty' }, h('p', {}, 'Add your first device to get its token and DoH endpoint.')),
  ),
  h(
    'section',
    { class: 'panel', 'aria-labelledby': 'doh-title' },
    h('h2', { id: 'doh-title' }, 'Connect over HTTPS'),
    h(
      'p',
      { class: 'muted' },
      'Your client must send the device token in an HTTP header. URL-only clients need a local proxy to add it. Android Private DNS uses DoT and is unsupported. IP authorization only applies to UDP and TCP.',
    ),
    h(
      'div',
      { class: 'stack' },
      secretField('doh-url', 'Address', dohUrl()),
      h(
        'div',
        { class: 'field' },
        h('h3', {}, 'Header'),
        h('code', { class: 'block' }, 'Authorization: Bearer <device token>'),
      ),
    ),
  ),
]

const clientsView = (config) => [
  head('Allowed IPs', 'Allow classic DNS over UDP and TCP by source IP address.'),
  h(
    'section',
    { class: 'panel', 'aria-labelledby': 'client-title' },
    h('h2', { id: 'client-title' }, 'Allow an IP address'),
    h(
      'p',
      { class: 'muted small' },
      'Enter a public address you control. Everyone sharing it can use your DNS, including other subscribers behind carrier-grade NAT. Update it here if it changes.',
    ),
    config.profiles.length
      ? h(
          'form',
          {
            class: 'form-row',
            novalidate: true,
            onsubmit: async (event) => {
              event.preventDefault()
              const ip = $('client-ip').value
              const profileId = $('client-profile').value
              if (
                await save((next) => addClient(next, ip, profileId), {
                  errorId: 'client-error',
                  message: 'IP allowed. Changes may take up to 10 seconds.',
                })
              ) {
                if ($('client-ip')) {
                  $('client-ip').value = ''
                }
              }
            },
          },
          h(
            'div',
            { class: 'field' },
            h('label', { for: 'client-ip' }, 'IPv4 or IPv6 address'),
            h('input', {
              id: 'client-ip',
              'data-keep': true,
              class: 'mono',
              placeholder: '203.0.113.7',
              spellcheck: 'false',
              autocapitalize: 'off',
              autocomplete: 'off',
              'aria-describedby': 'client-error',
            }),
          ),
          h(
            'div',
            { class: 'field' },
            h('label', { for: 'client-profile' }, 'Profile'),
            h('select', { id: 'client-profile', 'data-keep': true }, profileOptions(config)),
          ),
          h('button', { id: 'client-submit', class: 'button primary' }, 'Allow IP'),
        )
      : h('p', {}, h('a', { href: '#/profiles' }, 'Create a profile'), ' before allowing IP addresses.'),
    h('p', { class: 'error', role: 'alert', id: 'client-error' }),
  ),
  h(
    'section',
    { class: 'panel', 'aria-label': 'Allowed addresses' },
    config.clients.length
      ? table(
          ['IP', 'Profile', ''],
          config.clients.map((client) =>
            h(
              'tr',
              {},
              cell('IP', h('span', { class: 'mono' }, client.ip)),
              cell(
                'Profile',
                profileSelect(
                  config,
                  `client-${client.ip}`,
                  `Profile for ${client.ip}`,
                  client.profileId,
                  (next) => getClient(next, client.ip),
                ),
              ),
              h(
                'td',
                { class: 'end' },
                h(
                  'button',
                  {
                    class: 'button quiet small remove',
                    'aria-label': `Remove ${client.ip}`,
                    onclick: () => {
                      const { store } = session
                      confirmDialog({
                        title: `Remove ${client.ip}?`,
                        submit: 'Remove IP',
                        message: 'IP removed.',
                        text: 'Queries from this address will be denied.',
                        run: () =>
                          store.update((next) => {
                            next.clients = next.clients.filter((c) => c.ip !== client.ip)
                          }),
                      })
                    },
                  },
                  'Remove',
                ),
              ),
            ),
          ),
        )
      : h('p', { class: 'muted' }, 'No IPs allowed. UDP and TCP queries are denied.'),
  ),
]

const RETENTION = [
  [0, 'Off'],
  [1, '1 hour'],
  [24, '1 day'],
  [72, '3 days'],
  [LIMITS.historyHours, '7 days'],
]

async function resetLog() {
  session.history = loading()
  session.log = loading()
  session.cursors = [undefined]
  await load('log')
}

async function changeRetention(hours) {
  const current = session
  const change = async () => {
    await current.store.update((config) => {
      config.historyHours = hours
    })
    if (session === current) {
      void resetLog()
    }
  }
  const previous = current.store.config.historyHours
  if (hours >= previous) {
    try {
      await change()
      if (session === current) {
        toast('Retention updated.')
      }
    } catch (error) {
      const text = session === current && explain(error)
      if (text) {
        toast(text)
      }
    }
    return
  }
  render() // Restore the saved value until confirmation.
  confirmDialog({
    title: hours ? 'Shorten retention?' : 'Turn off query logging?',
    text: hours
      ? 'Queries older than the new retention period will be deleted now.'
      : 'All saved queries will be deleted now. Totals will be preserved.',
    submit: hours ? 'Shorten retention' : 'Turn off and delete',
    message: 'Retention updated.',
    run: change,
  })
}

function historyTable(config) {
  const slot = session.log
  if (slot.status === 'error') {
    return failure(slot, 'log')
  }
  if (!slot.data) {
    return h('p', { class: 'muted' }, 'Loading…')
  }
  const entries = slot.data
  if (!entries.length && session.cursors.length === 1) {
    return h('p', { class: 'muted' }, 'No queries match these filters.')
  }
  return [
    table(
      ['Time', 'Domain', 'Result', 'Profile', ''],
      entries.map((entry) => {
        const list = entry.decision === 'blocked' ? 'allow' : 'block'
        const domain = historyDomain(entry.name)
        const known = config.profiles.find((p) => p.id === entry.profileId)
        const canAct =
          domain &&
          known &&
          ['blocked', 'cached', 'forwarded'].includes(entry.decision) &&
          !known[list].includes(domain)
        return h(
          'tr',
          {},
          cell(
            'Time',
            h(
              'time',
              { class: 'time', datetime: new Date(entry.time).toISOString() },
              dateTime.format(entry.time),
            ),
          ),
          cell(
            'Domain',
            h(
              'div',
              {},
              h('span', { class: 'mono' }, entry.name),
              h(
                'div',
                { class: 'muted small' },
                `${typeName(entry.type)} over ${TRANSPORTS[entry.transport] ?? entry.transport}`,
              ),
            ),
          ),
          cell('Result', decisionTag(entry.decision)),
          cell('Profile', profileName(config, entry.profileId)),
          h(
            'td',
            { class: 'end' },
            canAct &&
              h(
                'button',
                {
                  class: 'button quiet small',
                  'aria-label': `${list === 'allow' ? 'Allow' : 'Block'} ${domain} in ${known.name}`,
                  onclick: () =>
                    save((next) => addRules(next, known.id, list, [domain]), {
                      optimistic: true,
                      message: `${domain} ${list === 'allow' ? 'allowed' : 'blocked'} in ${known.name}.`,
                    }),
                },
                list === 'allow' ? 'Allow' : 'Block',
              ),
          ),
        )
      }),
    ),
    h(
      'div',
      { class: 'panel-head' },
      note('Page ' + session.cursors.length + ' · ' + plural(entries.length, 'query', 'queries')),
      h(
        'div',
        { class: 'actions' },
        h(
          'button',
          {
            class: 'button small',
            disabled: session.cursors.length === 1 || slot.status === 'loading',
            onclick: () => {
              session.cursors.pop()
              void load('log')
            },
          },
          'Newer',
        ),
        h(
          'button',
          {
            class: 'button small',
            disabled: !slot.cursor || slot.status === 'loading',
            onclick: () => {
              session.cursors.push(slot.cursor)
              void load('log')
            },
          },
          'Older',
        ),
      ),
    ),
  ]
}

function historyView(config) {
  const hours = config.historyHours
  const options = RETENTION.some(([value]) => value === hours)
    ? RETENTION
    : [...RETENTION, [hours, plural(hours, 'hour', 'hours')]].sort((a, b) => a[0] - b[0])
  const filter = session.filter
  const apply = (event) => {
    event.preventDefault()
    const from = $('filter-from').value
    const to = $('filter-to').value
    if (from && to && from > to) {
      toast('Start time must precede end time.')
      return
    }
    session.filter = {
      text: $('filter-text').value,
      decision: $('filter-decision').value,
      profileId: $('filter-profile').value,
      transport: $('filter-transport').value,
      type: Number($('filter-type').value),
      from: from ? Date.parse(from) : undefined,
      to: to ? Date.parse(to) + 59_999 : undefined,
    }
    void resetLog()
  }
  function dateField(id, label, time) {
    const value = time
      ? new Date(time - new Date(time).getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
      : ''
    return field(label, h('input', { id, type: 'datetime-local', value }))
  }
  return [
    head(
      'Query log',
      'Review DNS activity by domain, result and profile. The log excludes client IPs and device IDs.',
      hours > 0 && [
        refreshButton(['log']),
        h(
          'button',
          {
            id: 'clear-history',
            class: 'button quiet remove',
            onclick: () => {
              const current = session
              confirmDialog({
                title: 'Clear query log?',
                submit: 'Clear log',
                message: 'Query log cleared.',
                text: 'This permanently deletes all saved queries. Totals will be preserved.',
                run: async () => {
                  await current.api.clearHistory()
                  if (session === current) {
                    await resetLog()
                  }
                },
              })
            },
          },
          'Delete all',
        ),
      ],
    ),
    h(
      'section',
      { class: 'panel' },
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'retention' }, 'Keep queries for'),
        h(
          'select',
          {
            id: 'retention',
            value: String(hours),
            onchange: (event) => changeRetention(Number(event.currentTarget.value)),
          },
          options.map(([value, label]) => h('option', { value: String(value) }, label)),
        ),
        hours === 0 &&
          h(
            'p',
            { class: 'hint' },
            'Anyone with the admin token can view queried domains while logging is enabled.',
          ),
      ),
    ),
    hours > 0 &&
      h(
        'section',
        { class: 'panel stack', 'aria-label': 'Saved queries' },
        h(
          'form',
          { class: 'form-row', onsubmit: apply },
          h(
            'div',
            { class: 'field' },
            h('label', { for: 'filter-text' }, 'Domain'),
            h('input', {
              id: 'filter-text',
              type: 'search',
              value: session.filter.text,
              spellcheck: 'false',
              autocapitalize: 'off',
              autocomplete: 'off',
              placeholder: 'Search',
              maxlength: 253,
            }),
          ),
          h(
            'div',
            { class: 'field' },
            h('label', { for: 'filter-decision' }, 'Result'),
            h(
              'select',
              { id: 'filter-decision', value: session.filter.decision },
              h('option', { value: '' }, 'All'),
              Object.entries(DECISIONS).map(([value, label]) => h('option', { value }, label)),
            ),
          ),
          h(
            'div',
            { class: 'field' },
            h('label', { for: 'filter-profile' }, 'Profile'),
            h(
              'select',
              { id: 'filter-profile', value: session.filter.profileId },
              h('option', { value: '' }, 'All'),
              profileOptions(config),
            ),
          ),
          choice(
            'filter-transport',
            'Protocol',
            [['', 'All'], ...Object.entries(TRANSPORTS)],
            filter.transport ?? '',
          ),
          choice(
            'filter-type',
            'DNS type',
            [
              ['0', 'All'],
              ...[1, 28, 5, 2, 6, 12, 15, 16, 33, 43, 48, 64, 65, 255].map((type) => [
                String(type),
                typeName(type),
              ]),
            ],
            String(filter.type ?? 0),
          ),
          dateField('filter-from', 'From', filter.from),
          dateField('filter-to', 'Through', filter.to),
          submitButton('apply-filters', 'Search'),
          h(
            'button',
            {
              type: 'button',
              class: 'button',
              onclick: () => {
                session.filter = { text: '', decision: '', profileId: '' }
                void resetLog()
              },
            },
            'Reset',
          ),
        ),
        h('div', { id: 'history-results', class: 'stack' }, historyTable(config)),
      ),
  ]
}

// ---------- Navigation and rendering ----------

const ROUTES = {
  '': { label: 'Overview', view: overviewView, data: ['stats', 'history'] },
  profiles: { label: 'Profiles', view: profilesView, count: (config) => config.profiles.length },
  devices: {
    label: 'Devices',
    data: ['deviceTotals'],
    view: devicesView,
    count: (config) => config.devices.length,
  },
  ips: { label: 'Allowed IPs', view: clientsView, count: (config) => config.clients.length },
  history: { label: 'Query log', view: historyView, data: ['log'] },
  tools: { label: 'Tools', view: toolsView },
}

function route() {
  const [, name = '', id] = location.hash.split('/')
  return Object.hasOwn(ROUTES, name) ? { name, id } : { name: '' }
}

let pauseTimer
function render() {
  clearTimeout(pauseTimer)
  if (!session) {
    return
  }
  const { config } = session.store
  const { name, id } = route()
  const nextPause = Math.min(
    ...config.profiles.map((profile) => profile.pauseUntil).filter((time) => time > Date.now()),
  )
  if (name === 'profiles' && Number.isFinite(nextPause)) {
    pauseTimer = setTimeout(render, Math.max(0, nextPause - Date.now() + 50))
  }
  const view = $('view')

  // Keep focus and pending edits across renders.
  const focused = document.activeElement
  const focusId = (view.contains(focused) || $('nav').contains(focused)) && focused.id
  const selection =
    focused?.tagName === 'INPUT' && focused.type !== 'checkbox'
      ? [focused.selectionStart, focused.selectionEnd]
      : null
  const kept = [...view.querySelectorAll('[data-keep]')].map((field) => [field.id, field.value])

  $('nav').replaceChildren(
    ...Object.entries(ROUTES).map(([key, { label, count }]) =>
      h(
        'a',
        {
          id: `nav-${key}`,
          href: `#/${key}`,
          'aria-current': key === name && 'page',
        },
        icon(key || 'overview'),
        label,
        count && h('span', {}, number.format(count(config))),
      ),
    ),
  )
  view.replaceChildren(
    ...(name === 'profiles' && id ? profileView(config, id) : ROUTES[name].view(config)).filter(Boolean),
  )

  if (view.dataset.route === location.hash) {
    for (const [fieldId, value] of kept) {
      const field = $(fieldId)
      if (!field) {
        continue
      }
      field.value = value
      if (field?.tagName === 'SELECT' && field.selectedIndex < 0) {
        field.selectedIndex = 0
      }
    }
  }
  view.dataset.route = location.hash

  if (focusId && $(focusId)) {
    $(focusId).focus({ preventScroll: true })
    if (selection && selection[0] !== null) {
      $(focusId).setSelectionRange(...selection)
    }
  } else if (focused !== document.activeElement && !dialog.open) {
    view.focus({ preventScroll: true }) // The focused control was removed.
  }
}

function navigate() {
  if (!session) {
    return
  }
  closeDialog()
  const { name } = route()
  session.cursors = [undefined]
  render()
  if (name === 'profiles' && route().id && !session.updating) {
    void load('lists')
  }
  ROUTES[name].data?.forEach(load)
  const title = $('title')
  document.title = `${title.textContent} · Orange Hole`
  scrollTo(0, 0)
  title.focus({ preventScroll: true })
  // Center the active tab on mobile.
  const tab = $(`nav-${name}`)
  $('nav').scrollLeft = tab.offsetLeft - $('nav').clientWidth / 2 + tab.offsetWidth / 2
}

// ---------- Sign in ----------

$('login-form').addEventListener('submit', (event) => {
  void signIn(event)
})

async function signIn(event) {
  event.preventDefault()
  const button = $('login-submit')
  const input = $('admin-token')
  if (button.disabled) {
    return
  }
  const token = input.value.trim()
  if (!isAdminToken(token)) {
    $('login-error').textContent =
      token.length < ADMIN_TOKEN_MIN
        ? `Your admin token must have at least ${ADMIN_TOKEN_MIN} characters.`
        : 'This token contains spaces or unsupported characters. Check it and try again.'
    input.focus()
    return
  }
  $('login-error').textContent = ''
  button.disabled = true
  button.textContent = 'Signing in…'
  const api = createApi(token)
  try {
    const config = await api.getConfig()
    input.value = ''
    startSession(api, config)
  } catch (error) {
    api.close()
    $('login-error').textContent =
      error instanceof ApiError ? error.message : 'Could not open the dashboard. Reload the page.'
    input.focus()
  } finally {
    button.disabled = false
    button.textContent = 'Sign in'
  }
}

$('lock').addEventListener('click', () => lock())
$('skip').addEventListener('click', (event) => {
  event.preventDefault()
  $('view').focus()
})
addEventListener('hashchange', navigate)
// Avoid restoring an unlocked session from the back-forward cache.
addEventListener('pagehide', () => {
  lock()
  $('admin-token').value = ''
})
$('admin-token').focus()
