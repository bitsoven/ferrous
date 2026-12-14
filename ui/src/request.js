import './app.css';

// Public device page: talks to the unauthenticated POST /api/time-requests with no admin credentials.
const form = document.getElementById('request-form');
const categoryInput = document.getElementById('category');
const minutesInput = document.getElementById('minutes');
const submitBtn = document.getElementById('submit-btn');
const submitLabel = document.getElementById('submit-label');
const statusEl = document.getElementById('request-status');
const presetBtns = Array.from(document.querySelectorAll('.seg button[data-minutes]'));

function syncPresets() {
  const current = String(minutesInput.value).trim();
  for (const btn of presetBtns) {
    btn.setAttribute('aria-pressed', btn.dataset.minutes === current ? 'true' : 'false');
  }
}

for (const btn of presetBtns) {
  btn.addEventListener('click', () => {
    minutesInput.value = btn.dataset.minutes;
    syncPresets();
  });
}
minutesInput.addEventListener('input', syncPresets);
syncPresets();

function show(kind, message) {
  statusEl.hidden = false;
  statusEl.className = `alert ${kind === 'ok' ? 'alert-ok' : 'alert-error'}`;
  statusEl.setAttribute('role', kind === 'ok' ? 'status' : 'alert');
  statusEl.textContent = message;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const category = categoryInput.value.trim();
  if (!category) {
    show('error', 'Enter a category (for example, social).');
    categoryInput.focus();
    return;
  }
  const minutes = Number(minutesInput.value);
  if (!Number.isInteger(minutes) || minutes < 5 || minutes > 120) {
    show('error', 'Minutes must be a whole number between 5 and 120.');
    minutesInput.focus();
    return;
  }

  submitBtn.disabled = true;
  submitLabel.textContent = 'Sending…';
  statusEl.hidden = true;
  try {
    const res = await fetch('/api/time-requests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ category, minutes }),
    });
    const text = res.status === 204 ? '' : await res.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!res.ok) {
      const message =
        (data && typeof data.error === 'string' && data.error) ||
        (text && text.trim().slice(0, 200)) ||
        `Request failed (HTTP ${res.status})`;
      show('error', message);
      return;
    }
    show('ok', "Request sent to your parent's dashboard");
    form.reset();
    minutesInput.value = '30';
    syncPresets();
  } catch {
    show('error', 'Could not reach the Ferrous server. Check the connection and try again.');
  } finally {
    submitBtn.disabled = false;
    submitLabel.textContent = 'Send request';
  }
});
