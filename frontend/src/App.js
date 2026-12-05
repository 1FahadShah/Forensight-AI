import { useState, useEffect } from 'react';
import { Shield, Database, Activity, FileText, BarChart3 } from 'lucide-react';

function App() {
  const [status, setStatus] = useState('checking');

  useEffect(() => {
    fetch('http://localhost:8000/health')
      .then(() => setStatus('online'))
      .catch(() => setStatus('offline'));
  }, []);

  return (
    <div style={{ minHeight: '100vh', background: '#0f172a', color: '#e2e8f0', fontFamily: 'system-ui, sans-serif' }}>
      <nav style={{ background: '#1e293b', padding: '1rem 2rem', display: 'flex', alignItems: 'center', gap: '2rem', borderBottom: '1px solid #334155' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Shield size={28} color='#22d3ee' />
          <span style={{ fontSize: '1.5rem', fontWeight: 'bold', letterSpacing: '-0.5px' }}>Forensight-AI</span>
        </div>
        <div style={{ display: 'flex', gap: '1.5rem', fontSize: '0.9rem' }}>
          <a href='#' style={{ color: '#94a3b8', textDecoration: 'none' }}>Evidence</a>
          <a href='#' style={{ color: '#94a3b8', textDecoration: 'none' }}>Analysis</a>
          <a href='#' style={{ color: '#94a3b8', textDecoration: 'none' }}>Reports</a>
        </div>
        <div style={{ marginLeft: 'auto' }}>
          <span style={{ padding: '0.25rem 0.75rem', background: status === 'online' ? '#16a34a' : '#dc2626', color: '#fff', borderRadius: '999px', fontSize: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
            <Activity size={12} />
            {status}
          </span>
        </div>
      </nav>

      <main style={{ padding: '3rem 2rem', maxWidth: '1200px', margin: '0 auto' }}>
        <h1 style={{ fontSize: '2.5rem', marginBottom: '0.5rem', color: '#22d3ee' }}>Database Forensics Dashboard</h1>
        <p style={{ color: '#94a3b8', marginBottom: '3rem' }}>AI-powered extraction, analysis, and reporting for database forensic investigations.</p>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '1.5rem', marginBottom: '3rem' }}>
          {[{
            icon: <Database size={36} color='#38bdf8' />,
            title: 'Evidence Extraction',
            desc: 'Connect to MySQL, PostgreSQL, MSSQL, SQLite & extract transaction logs.'
          }, {
            icon: <Activity size={36} color='#22d3ee' />,
            title: 'AI Anomaly Detection',
            desc: 'Isolation Forest & LOF models flag suspicious DB operations.'
          }, {
            icon: <FileText size={36} color='#a78bfa' />,
            title: 'Forensic Reports',
            desc: 'Generate chain-of-custody PDF/HTML reports for legal admissibility.'
          }].map((card) => (
            <div key={card.title} style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '0.75rem', padding: '1.5rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <div>{card.icon}</div>
              <h3 style={{ margin: 0, fontSize: '1.1rem', color: '#f8fafc' }}>{card.title}</h3>
              <p style={{ margin: 0, color: '#94a3b8', fontSize: '0.9rem' }}>{card.desc}</p>
            </div>
          ))}
        </div>
      </main>
    </div>
  );
}

export default App;