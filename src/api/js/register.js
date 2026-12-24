document.getElementById('submit-btn').addEventListener('click', submit);
document.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); });

async function submit() {
  const orgName = document.getElementById('org-input').value.trim();
  const email   = document.getElementById('email-input').value.trim();
  const errEl   = document.getElementById('error-msg');
  const btn     = document.getElementById('submit-btn');

  errEl.style.display = 'none';

  if (!orgName) { showError('Please enter your org or project name.'); return; }
  if (!email)   { showError('Please enter your email address.'); return; }

  btn.disabled = true;
  btn.textContent = 'Sending…';

  try {
    const r = await fetch('/api/v1/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ orgName, email }),
    });
    const data = await r.json();
    if (!r.ok) { showError(data.error || 'Something went wrong — try again.'); return; }

    document.getElementById('sent-to').textContent = email;
    document.getElementById('form-view').style.display   = 'none';
    document.getElementById('success-view').style.display = 'block';
  } catch {
    showError('Network error — check your connection and try again.');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Get API key';
  }
}

function showError(msg) {
  const el = document.getElementById('error-msg');
  el.textContent = msg;
  el.style.display = 'block';
}
