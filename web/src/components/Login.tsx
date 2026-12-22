// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { useEffect, useState } from 'react';
import { ApiError, signIn } from '../api';
import type { Theme } from '../theme';
import { FleetArt, Logo } from './Logo';

const WRONG = 'Wrong username or password.';

export default function Login({
  onLogin,
  theme,
  onToggleTheme,
  initialError = '',
}: {
  onLogin: () => void;
  theme: Theme;
  onToggleTheme: () => void;
  initialError?: string;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(initialError);
  const [busy, setBusy] = useState(false);
  const host = window.location.host || window.location.hostname;

  useEffect(() => {
    if (initialError) setError(initialError);
  }, [initialError]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const user = username.trim();
    if (!user || !password) {
      setError(WRONG);
      return;
    }
    setBusy(true);
    setError('');
    try {
      await signIn(user, password);
      onLogin();
    } catch (err) {
      if (err instanceof ApiError) setError(err.status === 401 ? WRONG : err.message);
      else setError('Could not reach the control plane. Check the URL and try again.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth">
      <FleetArt className="auth__art" />
      <button
        type="button"
        className="auth__theme"
        onClick={onToggleTheme}
        aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
        title={theme === 'dark' ? 'Light theme' : 'Dark theme'}
      >
        {theme === 'dark' ? (
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
            <circle cx="12" cy="12" r="4" />
            <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
          </svg>
        ) : (
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" />
          </svg>
        )}
      </button>

      <main className="auth__main">
        <Logo size={72} title="Duvora" />
        <h1 className="auth__title">Sign in to Duvora</h1>
        <p className="auth__sub">Your DPU fleet, in your control. Preview every change before it applies.</p>

        <form className="auth__form" onSubmit={submit} noValidate>
          <div className="auth__fields">
            <label className="auth__field">
              <input
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  if (error) setError('');
                }}
                placeholder=" "
                autoFocus
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                autoComplete="username"
                disabled={busy}
                aria-invalid={Boolean(error)}
              />
              <span>Username</span>
            </label>
            <label className="auth__field">
              <input
                type="password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (error) setError('');
                }}
                placeholder=" "
                autoComplete="current-password"
                disabled={busy}
                aria-invalid={Boolean(error)}
              />
              <span>Password</span>
            </label>
          </div>
          {error ? (
            <p className="auth__error" role="alert" aria-live="assertive">
              {error}
            </p>
          ) : null}
          <button type="submit" className="primary auth__submit" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <p className="auth__host">
          Connecting to <code>{host}</code>
        </p>
      </main>

      <footer className="auth__foot">
        <span>Zyvor AI Labs</span>
        <span aria-hidden="true">·</span>
        <span>Simulation-first evaluation release</span>
      </footer>
    </div>
  );
}
