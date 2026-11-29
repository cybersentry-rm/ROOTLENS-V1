import { useState, type FormEvent } from 'react'
import { Activity, ArrowRight, LockKeyhole, ShieldCheck } from 'lucide-react'

interface AuthScreenProps {
  busy: boolean
  error: string | null
  onSubmit: (email: string, password: string, createAccount: boolean) => void
}

export function AuthScreen({ busy, error, onSubmit }: AuthScreenProps) {
  const [createAccount, setCreateAccount] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    onSubmit(email.trim(), password, createAccount)
  }

  return (
    <main className="auth-page">
      <section className="auth-card panel">
        <div className="auth-brand"><span className="brand-mark"><Activity size={18} /></span>Root<span>Lens</span></div>
        <div className="hero-eyebrow"><span /> ROOT CAUSE INTELLIGENCE</div>
        <h1>{createAccount ? 'Create your workspace' : 'Welcome back'}</h1>
        <p className="auth-copy">
          Sign in to your private Inspector workspace and continue investigating with evidence, timelines, and clear RCA.
        </p>
        <form className="auth-form" onSubmit={submit}>
          <label htmlFor="auth-email">Work email</label>
          <input
            id="auth-email"
            type="email"
            autoComplete="email"
            required
            maxLength={254}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            placeholder="you@company.com"
          />
          <label htmlFor="auth-password">Password</label>
          <input
            id="auth-password"
            type="password"
            autoComplete={createAccount ? 'new-password' : 'current-password'}
            required
            minLength={createAccount ? 12 : 1}
            maxLength={128}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            placeholder={createAccount ? 'At least 12 characters' : 'Your password'}
          />
          {error && <div role="alert" className="error-banner">{error}</div>}
          <button type="submit" className="primary-button auth-submit" disabled={busy}>
            {busy ? 'Connecting securely…' : createAccount ? 'Create account' : 'Sign in'}
            {!busy && <ArrowRight size={16} />}
          </button>
        </form>
        <button
          type="button"
          className="auth-mode-toggle"
          onClick={() => setCreateAccount((value) => !value)}
        >
          {createAccount ? 'Already have an account? Sign in' : 'New to RootLens? Create an account'}
        </button>
        <div className="auth-security">
          <span><LockKeyhole size={14} /> Passwords are securely hashed</span>
          <span><ShieldCheck size={14} /> Your investigations are private to your account</span>
        </div>
      </section>
    </main>
  )
}
