// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT
'use strict';

const form = document.getElementById('login');
const error = document.getElementById('error');
const submit = form.querySelector('button');
const { username, password, code, confirmation } = form.elements;

function showError(message, field) {
  error.textContent = message;
  error.hidden = false;
  field.focus();
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (submit.disabled) return;
  if (code) {
    if (Array.from(password.value).length < 16 || new TextEncoder().encode(password.value).length > 1024) {
      return showError('Das Passwort muss mindestens 16 Zeichen lang sein und darf höchstens 1024 Bytes umfassen.', password);
    }
    if (password.value === code.value) {
      return showError('Wähle ein anderes Passwort als den Einrichtungscode.', password);
    }
    if (password.value !== confirmation.value) {
      return showError('Die Passwörter stimmen nicht überein.', confirmation);
    }
  }
  submit.disabled = true;
  error.hidden = true;
  let message;
  try {
    const response = await fetch(form.action, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Monitor': '1' },
      mode: 'same-origin',
      referrerPolicy: 'origin',
      cache: 'no-store',
      redirect: 'error',
      body: JSON.stringify(code
        ? { code: code.value, password: password.value, confirmation: confirmation.value }
        : { username: username.value.trim(), password: password.value }),
    });
    if (response.ok || (code && response.status === 409)) {
      location.reload();
      return;
    }
    const data = await response.json();
    message = data.error || 'Anmeldung fehlgeschlagen.';
  } catch {
    message = 'Zentrale nicht erreichbar. Bitte versuche es erneut.';
  } finally {
    password.value = '';
    if (code) code.value = confirmation.value = '';
  }
  submit.disabled = false;
  showError(message, code || password);
});
