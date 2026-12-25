const params = new URLSearchParams(location.search);
const err    = params.get('error');
if (err) {
  const banner = document.getElementById('error-banner');
  banner.style.display = 'block';
  banner.textContent = err === 'expired'
    ? 'That login link has expired or already been used. Request a new one below.'
    : err === 'invalid'
    ? 'Invalid login link.'
    : err === 'github_token' || err === 'github_user'
    ? 'GitHub sign-in failed — please try again.'
    : err === 'account_conflict'
    ? 'Your SBOMix account is linked to a different GitHub account. Sign in with your email below.'
    : 'Something went wrong — please try again.';
}

document.getElementById('btn').addEventListener('click', send);
document.getElementById('email').addEventListener('keydown', e => { if (e.key === 'Enter') send(); });

async function send() {
  const email = document.getElementById('email').value.trim();
  const msg   = document.getElementById('msg');
  const btn   = document.getElementById('btn');
  msg.className = 'msg';
  msg.style.display = 'none';
  if (!email) {
    msg.className = 'msg err';
    msg.textContent = 'Please enter your email.';
    msg.style.display = 'block';
    return;
  }
  btn.disabled = true;
  btn.textContent = 'Sending…';
  try {
    const r = await fetch('/api/v1/login', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ email }),
    });
    const j = await r.json();
    if (r.ok) {
      msg.className = 'msg ok';
      msg.textContent = j.message;
    } else {
      msg.className = 'msg err';
      msg.textContent = j.error || 'Request failed.';
    }
    msg.style.display = 'block';
  } catch {
    msg.className = 'msg err';
    msg.textContent = 'Network error — please try again.';
    msg.style.display = 'block';
  }
  btn.disabled = false;
  btn.textContent = 'Send magic link';
}
