// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT
'use strict';

const form = document.getElementById('login');
const error = document.getElementById('error');
const submit = form.querySelector('button');
form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (submit.disabled) return;
  submit.disabled = true;
  error.hidden = true;
  const { username, password } = form.elements;
  try {
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Monitor': '1' },
      mode: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      body: JSON.stringify({ username: username.value.trim(), password: password.value }),
    });
    const data = await response.json();
    if (response.ok) {
      password.value = '';
      location.reload();
      return;
    }
    error.textContent = data.error || 'Anmeldung fehlgeschlagen.';
  } catch {
    error.textContent = 'Zentrale nicht erreichbar. Bitte versuche es erneut.';
  }
  password.value = '';
  error.hidden = false;
  submit.disabled = false;
  password.focus();
});
