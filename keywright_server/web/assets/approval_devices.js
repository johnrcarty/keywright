// Only on the broker origin. Following a link never starts a ceremony or applies a decision.
const button = document.querySelector('button[data-passkey]')
const statusLine = document.getElementById('passkey-status')
const pairing = button.dataset.passkey === 'pair'
const base = location.pathname

async function post(step, body) {
  const response = await fetch(`${base}/${step}${location.search}`, {
    method: 'POST', credentials: 'same-origin', redirect: 'error',
    headers: { 'Content-Type': 'application/json', 'X-Review-Revision': button.dataset.revision || '' },
    body: JSON.stringify(body)
  })
  if (!response.ok) throw new Error('Request unavailable')
  return response.json()
}

if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON ||
    !window.PublicKeyCredential?.parseRequestOptionsFromJSON || !PublicKeyCredential.prototype.toJSON) {
  button.disabled = true
  statusLine.textContent = 'Passkeys require a newer browser. No decision has been made.'
}

button.addEventListener('click', async () => {
  button.disabled = true
  statusLine.textContent = 'Waiting for your device…'
  let submitted = false
  try {
    const { ceremony, publicKey } = await post('begin')
    const credential = pairing
      ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey) })
      : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey) })
    if (!credential) throw new Error('Cancelled')
    submitted = true
    await post('finish', { ceremony, credential: credential.toJSON() })
    location.replace(pairing ? base : base.split('/confirm/')[0])
  } catch {
    statusLine.textContent = submitted
      ? 'Could not confirm the outcome. Check the current status before trying again.'
      : 'Verification did not finish. Reload to check the current status.'
  }
})
