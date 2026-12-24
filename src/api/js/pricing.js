function setBilling(mode) {
  const annual = mode === 'annual';
  document.getElementById('btn-monthly').classList.toggle('active', !annual);
  document.getElementById('btn-annual').classList.toggle('active', annual);
  document.querySelectorAll('.price-monthly').forEach(el  => el.style.display = annual ? 'none' : '');
  document.querySelectorAll('.price-annual').forEach(el   => el.style.display = annual ? '' : 'none');
  document.querySelectorAll('.period-monthly').forEach(el => el.style.display = annual ? 'none' : '');
  document.querySelectorAll('.period-annual').forEach(el  => el.style.display = annual ? '' : 'none');
  document.querySelectorAll('.save-monthly').forEach(el   => el.style.display = annual ? 'none' : '');
  document.querySelectorAll('.save-annual').forEach(el    => el.style.display = annual ? '' : 'none');
}

document.getElementById('btn-monthly').addEventListener('click', () => setBilling('monthly'));
document.getElementById('btn-annual').addEventListener('click',  () => setBilling('annual'));

document.querySelectorAll('.faq-q').forEach(btn => {
  btn.addEventListener('click', () => {
    const item    = btn.closest('.faq-item');
    const wasOpen = item.classList.contains('open');
    document.querySelectorAll('.faq-item').forEach(i => i.classList.remove('open'));
    if (!wasOpen) item.classList.add('open');
  });
});
