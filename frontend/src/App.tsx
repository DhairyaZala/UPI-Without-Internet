import { useEffect } from 'react';
import { initApp } from './lib/actions';
import { setState, useStore } from './lib/store';
import type { View } from './lib/store';
import { PhoneView } from './views/PhoneView';
import { MeshView } from './views/MeshView';
import { ServerView } from './views/ServerView';

const TABS: { id: View; label: string }[] = [
  { id: 'phone', label: 'Phone' },
  { id: 'mesh', label: 'Mesh' },
  { id: 'server', label: 'Server' },
];

export function App() {
  const s = useStore();

  useEffect(() => {
    void initApp();
  }, []);

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-name">UPI Mesh</span>
          <span className="brand-tag">Pay with no signal. Settle when anyone gets one.</span>
        </div>
        <nav className="tabs" aria-label="Views">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={`tab${s.view === t.id ? ' active' : ''}`}
              aria-current={s.view === t.id ? 'page' : undefined}
              onClick={() => setState({ view: t.id })}
            >
              {t.label}
            </button>
          ))}
        </nav>
        <div className={`api-status ${s.apiOk === false ? 'down' : s.apiOk ? 'up' : ''}`} role="status">
          {s.apiOk === null && 'Connecting to API…'}
          {s.apiOk === true && (s.serverKey ? `API up · server key ${s.serverKey.keyId.slice(0, 8)}` : 'API up')}
          {s.apiOk === false && 'API unreachable'}
        </div>
      </header>

      {s.apiOk === false && (
        <div className="banner" role="alert">
          Can’t reach the Spring Boot API on port 8080. Start it with <code>./mvnw spring-boot:run</code> in the
          project root. Phones that already cached the server key can still sign and queue payments.
        </div>
      )}

      <main>
        {s.view === 'phone' && <PhoneView />}
        {s.view === 'mesh' && <MeshView />}
        {s.view === 'server' && <ServerView />}
      </main>
    </div>
  );
}
