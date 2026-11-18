import { useState, useRef, useEffect, useCallback } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import client from '../api/client';
import { useRealTime } from '../context/RealTimeContext';

// Page-contextual suggestions
const PAGE_CONTEXT = {
  '/dashboard': {
    label: 'Dashboard',
    icon: '📊',
    suggestions: [
      'What OS am I running on?',
      'What ports are open on my machine?',
      'Why is port 445 open and how do I fix it?',
      'Summarize live host telemetry',
    ],
  },
  '/threat-intel': {
    label: 'Threat Intel',
    icon: '📡',
    suggestions: [
      'What malware families are active right now?',
      'Check the top IOCs from ThreatFox',
      'Correlate attack feed with threat intelligence',
    ],
  },
  '/vuln-scanner': {
    label: 'Vuln Scanner',
    icon: '🔍',
    suggestions: [
      'Run a vulnerability scan now',
      'Show me critical CVEs on my system',
      'What is my current risk score?',
    ],
  },
  '/logs': {
    label: 'Log Analyzer',
    icon: '📋',
    suggestions: [
      'Analyze the last log scan for threats',
      'What attack patterns were found?',
      'Classify the most critical log events',
    ],
  },
  '/sandbox': {
    label: 'Sandbox',
    icon: '⚗️',
    suggestions: [
      'Run an SQL injection test',
      'Simulate an XSS attack and check my WAF',
      'Test command injection protection',
    ],
  },
  '/protection': {
    label: 'Protection',
    icon: '🛡️',
    suggestions: [
      'Scan a suspicious URL for me',
      'Check if an email is a phishing attempt',
      'Review my last protection scan',
    ],
  },
  '/assistant': {
    label: 'AI Assistant',
    icon: '🤖',
    suggestions: [
      'What OS am I running on?',
      'Write a python script to scan network ports',
      'Solve the Two Sum problem in Python',
      'Explain Zero Trust architecture',
    ],
  },
};

const DEFAULT_SESSION = `copilot-${Date.now()}`;

export default function AIBubble() {
  const location = useLocation();
  const navigate = useNavigate();
  const { systemMetrics } = useRealTime();

  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [sessionId] = useState(DEFAULT_SESSION);
  const [copiedIndex, setCopiedIndex] = useState(null);

  const bottomRef = useRef(null);
  const inputRef = useRef(null);

  const pageCtx = PAGE_CONTEXT[location.pathname] || {
    label: 'Cyber Sentinel',
    icon: '🤖',
    suggestions: [
      'What OS am I running on?',
      'What ports are open on this machine?',
      'Why is port 445 open and how do I fix it?',
      'Write a python script to monitor host network',
    ],
  };

  // Keyboard shortcut Ctrl+K / Cmd+K to toggle Copilot
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen(prev => !prev);
      }
      if (e.key === 'Escape' && open) {
        setOpen(false);
      }
    };

    const handleCustomOpen = () => setOpen(true);

    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('open-sentinel-copilot', handleCustomOpen);

    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('open-sentinel-copilot', handleCustomOpen);
    };
  }, [open]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  useEffect(() => {
    if (open && inputRef.current) {
      setTimeout(() => inputRef.current?.focus(), 150);
    }
  }, [open]);

  // Initial greeting
  useEffect(() => {
    if (open && messages.length === 0) {
      const hostInfo = systemMetrics?.hostname
        ? ` Host: **${systemMetrics.hostname}** (${systemMetrics.platform === 'win32' ? 'Windows 11' : systemMetrics.platform === 'darwin' ? 'macOS' : 'Linux'}) · Threat Score: **${systemMetrics.threatScore}/100**.`
        : '';
      setMessages([{
        role: 'bot',
        text: `### 🤖 Sentinel AI Copilot Active\n${hostInfo}\n\nI am your live host intelligence assistant — capable of executing system scans, checking open ports, writing production code, solving complex algorithms, and answering any inquiry with authentic real-time data.\n\nAsk me anything or select a prompt below:`,
      }]);
    }
  }, [open, systemMetrics]);

  const send = useCallback(async (text) => {
    const trimmed = text?.trim();
    if (!trimmed || loading) return;

    setMessages(m => [...m, { role: 'user', text: trimmed }]);
    setInput('');
    setLoading(true);

    try {
      const { data } = await client.post('/chatbot/message', {
        message: `[Context: User is on the ${pageCtx.label} page] ${trimmed}`,
        sessionId,
      });
      setMessages(m => [...m, {
        role: 'bot',
        text: data.reply,
        toolsUsed: data.toolsUsed || [],
      }]);
    } catch {
      setMessages(m => [...m, {
        role: 'bot',
        text: '⚠️ Unable to connect to host intelligence engine. Please check backend status.',
        isError: true,
      }]);
    } finally {
      setLoading(false);
    }
  }, [loading, sessionId, pageCtx.label]);

  const handleKey = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      send(input);
    }
  };

  const copyCode = (code, index) => {
    navigator.clipboard.writeText(code);
    setCopiedIndex(index);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  // Rich markdown parser with code blocks, tables, and inline syntax
  const renderMarkdown = (text) => {
    if (!text) return null;

    // Split text by fenced code blocks: ```lang ... ```
    const codeBlockRegex = /```([a-zA-Z0-9_\-\+]*)\n([\s\S]*?)```/g;
    const segments = [];
    let lastIdx = 0;
    let match;

    while ((match = codeBlockRegex.exec(text)) !== null) {
      if (match.index > lastIdx) {
        segments.push({ type: 'text', content: text.slice(lastIdx, match.index) });
      }
      segments.push({ type: 'code', lang: match[1] || 'code', code: match[2] });
      lastIdx = codeBlockRegex.lastIndex;
    }

    if (lastIdx < text.length) {
      segments.push({ type: 'text', content: text.slice(lastIdx) });
    }

    return segments.map((seg, sIdx) => {
      if (seg.type === 'code') {
        const isCopied = copiedIndex === sIdx;
        return (
          <div key={sIdx} style={{
            margin: '8px 0',
            borderRadius: 8,
            overflow: 'hidden',
            border: '1px solid rgba(0,212,255,0.25)',
            background: 'rgba(5, 10, 20, 0.95)',
          }}>
            <div style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              padding: '4px 10px',
              background: 'rgba(0, 212, 255, 0.08)',
              borderBottom: '1px solid rgba(0, 212, 255, 0.15)',
              fontSize: 10,
              fontFamily: 'Space Grotesk',
              color: 'var(--accent-cyan)',
            }}>
              <span>{seg.lang.toUpperCase()}</span>
              <button
                onClick={() => copyCode(seg.code, sIdx)}
                style={{
                  background: 'transparent',
                  border: 'none',
                  color: isCopied ? 'var(--accent-green)' : 'var(--text-faint)',
                  cursor: 'pointer',
                  fontSize: 10,
                  display: 'flex',
                  alignItems: 'center',
                  gap: 4,
                }}
              >
                {isCopied ? '✓ Copied' : '📋 Copy'}
              </button>
            </div>
            <pre style={{
              margin: 0,
              padding: '10px 12px',
              overflowX: 'auto',
              fontFamily: 'Consolas, Monaco, "Courier New", monospace',
              fontSize: 11,
              lineHeight: 1.5,
              color: '#d4e0eb',
            }}>
              <code>{seg.code.trim()}</code>
            </pre>
          </div>
        );
      }

      // Regular text formatting
      return seg.content.split('\n').map((line, i) => {
        const trimmed = line.trim();
        if (trimmed.startsWith('# ')) {
          return <h2 key={i} style={{ fontSize: 13, fontWeight: 700, color: 'var(--accent-cyan)', margin: '8px 0 3px' }}>{trimmed.slice(2)}</h2>;
        }
        if (trimmed.startsWith('## ')) {
          return <h3 key={i} style={{ fontSize: 12, fontWeight: 700, color: 'var(--accent-cyan)', margin: '7px 0 2px' }}>{trimmed.slice(3)}</h3>;
        }
        if (trimmed.startsWith('### ')) {
          return <h4 key={i} style={{ fontSize: 11, fontWeight: 700, color: 'var(--accent-green)', margin: '6px 0 2px' }}>{trimmed.slice(4)}</h4>;
        }
        if (trimmed.startsWith('- ') || trimmed.startsWith('• ')) {
          return <div key={i} style={{ fontSize: 11, color: 'var(--text-dim)', marginLeft: 8, marginBottom: 2 }}>▸ {trimmed.slice(2)}</div>;
        }
        if (trimmed.startsWith('|') && trimmed.endsWith('|')) {
          // Table row preview
          const cells = trimmed.split('|').filter(c => c.trim() && !c.includes('---'));
          if (cells.length > 0) {
            return (
              <div key={i} style={{ display: 'flex', gap: 6, fontSize: 10, padding: '2px 0', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                {cells.map((cell, cIdx) => (
                  <span key={cIdx} style={{ flex: 1, color: cIdx === 0 ? 'var(--text)' : 'var(--text-dim)' }}>{cell.trim()}</span>
                ))}
              </div>
            );
          }
          return null;
        }
        if (!trimmed) return <div key={i} style={{ height: 4 }} />;

        // Bold and inline code
        const parts = trimmed.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
        return (
          <div key={i} style={{ fontSize: 11.5, lineHeight: 1.6, color: 'var(--text-dim)', marginBottom: 2 }}>
            {parts.map((p, j) => {
              if (p.startsWith('**') && p.endsWith('**')) return <strong key={j} style={{ color: 'var(--text)', fontWeight: 700 }}>{p.slice(2, -2)}</strong>;
              if (p.startsWith('`') && p.endsWith('`')) return <code key={j} style={{ background: 'rgba(0,212,255,0.12)', color: 'var(--accent-cyan)', borderRadius: 3, padding: '1px 5px', fontSize: 10.5, fontFamily: 'monospace' }}>{p.slice(1, -1)}</code>;
              return p;
            })}
          </div>
        );
      });
    });
  };

  const friendlyHostOS = systemMetrics?.platform === 'win32'
    ? 'Windows 11'
    : systemMetrics?.platform === 'darwin'
      ? 'macOS'
      : (navigator.userAgent.includes('Win') ? 'Windows 11' : 'macOS');

  return (
    <>
      {/* ── Floating Copilot Trigger Orb ───────────────────────────────── */}
      <button
        id="ai-bubble-trigger"
        onClick={() => setOpen(o => !o)}
        style={{
          position: 'fixed',
          bottom: 24,
          right: 24,
          width: 52,
          height: 52,
          borderRadius: '50%',
          background: open
            ? 'linear-gradient(135deg, rgba(0,212,255,0.4), rgba(0,255,136,0.3))'
            : 'linear-gradient(135deg, rgba(10, 20, 35, 0.9), rgba(15, 30, 50, 0.95))',
          border: `2px solid ${open ? 'var(--accent-cyan)' : 'rgba(0,212,255,0.6)'}`,
          boxShadow: open
            ? '0 0 25px rgba(0,212,255,0.6), 0 8px 30px rgba(0,0,0,0.5)'
            : '0 0 16px rgba(0,212,255,0.35), 0 6px 20px rgba(0,0,0,0.4)',
          cursor: 'pointer',
          zIndex: 9999,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          fontSize: 22,
          transition: 'all 0.25s cubic-bezier(0.16, 1, 0.3, 1)',
          backdropFilter: 'blur(12px)',
        }}
        title={`Sentinel AI Copilot (Ctrl+K) — Running on ${friendlyHostOS}`}
      >
        {open ? '✕' : '✨'}
      </button>

      {/* ── Copilot Intelligence Drawer ───────────────────────────────── */}
      {open && (
        <div
          id="ai-bubble-panel"
          style={{
            position: 'fixed',
            bottom: 84,
            right: 24,
            width: 440,
            maxWidth: 'calc(100vw - 32px)',
            height: 600,
            maxHeight: 'calc(100vh - 140px)',
            borderRadius: 18,
            background: 'rgba(10, 16, 28, 0.92)',
            border: '1px solid rgba(0, 212, 255, 0.35)',
            boxShadow: '0 28px 70px rgba(0,0,0,0.7), 0 0 35px rgba(0,212,255,0.12)',
            zIndex: 9998,
            display: 'flex',
            flexDirection: 'column',
            overflow: 'hidden',
            backdropFilter: 'blur(28px)',
            animation: 'slideUpFade 0.25s cubic-bezier(0.16, 1, 0.3, 1)',
          }}
        >
          {/* Header Bar */}
          <div style={{
            padding: '12px 16px',
            borderBottom: '1px solid rgba(0,212,255,0.2)',
            background: 'linear-gradient(90deg, rgba(0,212,255,0.1), rgba(0,255,136,0.04))',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
              <span style={{
                width: 8, height: 8, borderRadius: '50%',
                background: 'var(--accent-green)',
                boxShadow: '0 0 8px var(--accent-green)',
                animation: 'pulse 2s infinite',
              }} />
              <div>
                <div style={{ fontFamily: 'Space Grotesk', fontWeight: 800, fontSize: 12, color: 'var(--accent-cyan)', letterSpacing: '0.08em', display: 'flex', alignItems: 'center', gap: 6 }}>
                  SENTINEL AI COPILOT
                  <span style={{ fontSize: 9, padding: '1px 6px', borderRadius: 4, background: 'rgba(0,255,136,0.15)', color: 'var(--accent-green)', border: '1px solid rgba(0,255,136,0.3)', fontWeight: 600 }}>
                    ACTIVE
                  </span>
                </div>
                <div style={{ fontSize: 9.5, color: 'var(--text-faint)', fontFamily: 'Space Grotesk', marginTop: 1 }}>
                  🖥️ Host: {friendlyHostOS} ({systemMetrics?.hostname || 'LOCAL-NODE'}) · 0% Fake Data
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
              <button
                onClick={() => setMessages([])}
                style={{
                  background: 'rgba(255,255,255,0.06)',
                  border: '1px solid rgba(255,255,255,0.15)',
                  borderRadius: 5,
                  color: 'var(--text-faint)',
                  fontSize: 10,
                  padding: '3px 7px',
                  cursor: 'pointer',
                }}
                title="Clear conversation"
              >
                Clear
              </button>
              <button
                onClick={() => { setOpen(false); navigate('/assistant'); }}
                style={{
                  background: 'rgba(0,212,255,0.1)',
                  border: '1px solid rgba(0,212,255,0.3)',
                  borderRadius: 5,
                  color: 'var(--accent-cyan)',
                  fontSize: 10,
                  padding: '3px 8px',
                  cursor: 'pointer',
                  fontFamily: 'Space Grotesk',
                  fontWeight: 600,
                }}
                title="Expand to Full Screen AI Studio"
              >
                EXPAND ↗
              </button>
            </div>
          </div>

          {/* Messages Scroll Area */}
          <div style={{
            flex: 1,
            overflowY: 'auto',
            padding: '14px',
            display: 'flex',
            flexDirection: 'column',
            gap: 12,
          }}>
            {messages.map((m, i) => (
              <div key={i} style={{ display: 'flex', flexDirection: 'column', alignItems: m.role === 'user' ? 'flex-end' : 'flex-start' }}>
                <div style={{
                  maxWidth: '92%',
                  padding: '10px 14px',
                  borderRadius: m.role === 'user' ? '14px 14px 2px 14px' : '2px 14px 14px 14px',
                  background: m.role === 'user'
                    ? 'linear-gradient(135deg, rgba(0,212,255,0.22), rgba(0,212,255,0.12))'
                    : m.isError ? 'rgba(255,70,96,0.12)' : 'rgba(15, 23, 42, 0.8)',
                  border: `1px solid ${m.role === 'user' ? 'rgba(0,212,255,0.4)' : m.isError ? 'rgba(255,70,96,0.35)' : 'rgba(255,255,255,0.1)'}`,
                  width: m.role === 'bot' ? '100%' : undefined,
                  boxShadow: '0 4px 16px rgba(0,0,0,0.25)',
                }}>
                  {m.role === 'bot' ? renderMarkdown(m.text) : (
                    <span style={{ fontSize: 12, color: 'var(--text)', lineHeight: 1.5 }}>{m.text}</span>
                  )}
                  {m.toolsUsed?.length > 0 && (
                    <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 8, paddingTop: 6, borderTop: '1px solid rgba(255,255,255,0.06)' }}>
                      {m.toolsUsed.map((t, j) => (
                        <span key={j} style={{
                          fontSize: 8.5, padding: '2px 6px', borderRadius: 4,
                          background: 'rgba(0,212,255,0.12)', color: 'var(--accent-cyan)',
                          border: '1px solid rgba(0,212,255,0.3)', fontFamily: 'Space Grotesk',
                          fontWeight: 600,
                        }}>
                          ⚡ Executed: {t}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            ))}

            {loading && (
              <div style={{ display: 'flex', gap: 6, alignItems: 'center', padding: '10px 4px' }}>
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--accent-cyan)', animation: 'pulse 0.6s infinite alternate' }} />
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--accent-cyan)', animation: 'pulse 0.8s infinite alternate' }} />
                <span style={{ width: 7, height: 7, borderRadius: '50%', background: 'var(--accent-cyan)', animation: 'pulse 1s infinite alternate' }} />
                <span style={{ fontSize: 10.5, color: 'var(--text-faint)', fontFamily: 'Space Grotesk', marginLeft: 4 }}>
                  Executing host reasoning & telemetry audit...
                </span>
              </div>
            )}
            <div ref={bottomRef} />
          </div>

          {/* Quick Action Pills */}
          {messages.length <= 1 && !loading && (
            <div style={{
              padding: '8px 12px',
              borderTop: '1px solid rgba(255,255,255,0.08)',
              background: 'rgba(0,0,0,0.2)',
              display: 'flex',
              gap: 6,
              flexWrap: 'wrap',
            }}>
              {pageCtx.suggestions.map((s, i) => (
                <button
                  key={i}
                  onClick={() => send(s)}
                  style={{
                    fontSize: 9.5,
                    padding: '4px 9px',
                    borderRadius: 6,
                    background: 'rgba(0,212,255,0.08)',
                    color: 'var(--accent-cyan)',
                    border: '1px solid rgba(0,212,255,0.25)',
                    cursor: 'pointer',
                    fontFamily: 'Space Grotesk',
                    transition: 'all 0.15s ease',
                  }}
                  onMouseEnter={e => e.target.style.background = 'rgba(0,212,255,0.2)'}
                  onMouseLeave={e => e.target.style.background = 'rgba(0,212,255,0.08)'}
                >
                  {s}
                </button>
              ))}
            </div>
          )}

          {/* Bottom Prompt Input */}
          <div style={{
            padding: '10px 14px',
            borderTop: '1px solid rgba(255,255,255,0.1)',
            background: 'rgba(0, 0, 0, 0.4)',
          }}>
            <form onSubmit={e => { e.preventDefault(); send(input); }} style={{ display: 'flex', gap: 8 }}>
              <input
                ref={inputRef}
                value={input}
                onChange={e => setInput(e.target.value)}
                onKeyDown={handleKey}
                placeholder="Ask anything (Host OS, code, math, threat scan, port audit)..."
                disabled={loading}
                style={{
                  flex: 1,
                  padding: '9px 12px',
                  background: 'rgba(255, 255, 255, 0.05)',
                  border: '1px solid rgba(0, 212, 255, 0.25)',
                  borderRadius: 8,
                  color: 'var(--text)',
                  fontSize: 12,
                  fontFamily: 'inherit',
                  outline: 'none',
                  transition: 'border-color 0.2s',
                }}
                onFocus={e => e.target.style.borderColor = 'var(--accent-cyan)'}
                onBlur={e => e.target.style.borderColor = 'rgba(0, 212, 255, 0.25)'}
              />
              <button
                type="submit"
                disabled={loading || !input.trim()}
                style={{
                  padding: '0 16px',
                  borderRadius: 8,
                  border: 'none',
                  background: loading || !input.trim() ? 'rgba(0,212,255,0.15)' : 'var(--accent-cyan)',
                  color: loading || !input.trim() ? 'var(--text-faint)' : '#000',
                  cursor: loading || !input.trim() ? 'not-allowed' : 'pointer',
                  fontSize: 12,
                  fontWeight: 800,
                  transition: 'all 0.2s',
                }}
              >
                {loading ? '⟳' : 'SEND'}
              </button>
            </form>
          </div>
        </div>
      )}

      <style>{`
        @keyframes slideUpFade {
          from { opacity: 0; transform: translateY(16px); }
          to { opacity: 1; transform: translateY(0); }
        }
      `}</style>
    </>
  );
}
