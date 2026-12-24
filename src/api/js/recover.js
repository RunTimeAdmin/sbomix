// /recover page: ask for a sign-in link.
document.getElementById('btn').addEventListener('click', async () => {
  const email = document.getElementById('email').value.trim();
  const msg = document.getElementById('msg');
  const btn = document.getElementById('btn');
  msg.className = 'msg'; msg.textContent = '';
  if (!email) { msg.className = 'msg err'; msg.textContent = 'Please enter your email.'; return; }
  btn.disabled = true; btn.textContent = 'Sending…';
  try {
    const r = await fetch('/api/v1/resend-key', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email }) });
    const j = await r.json();
    if (r.ok) { msg.className = 'msg ok'; msg.textContent = j.message; }
    else { msg.className = 'msg err'; msg.textContent = j.error || 'Request failed.'; }
  } catch { msg.className = 'msg err'; msg.textContent = 'Network error — please try again.'; }
  btn.disabled = false; btn.textContent = 'Send sign-in link';
});
