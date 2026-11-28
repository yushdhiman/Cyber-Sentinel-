import React, { useCallback, useEffect, useRef, useState } from 'react';
import { io as socketIO } from 'socket.io-client';
import client from '../api/client';
import { getSocketUrl } from '../api/config';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardFooter,
  CardHeader,
  EmptyState,
  PageHeader,
  Skeleton,
  useToast,
} from '../components/ui';

const QUICK_PROMPTS = [
  'Summarize active threats and current host risk score',
  'List suspicious network connections and open ports',
  'Explain the latest CISA KEV vulnerabilities',
  'Propose containment for any critical-severity IPs',
];

/**
 * Safe inline & block markdown renderer (zero dangerouslySetInnerHTML).
 */
function renderInline(text) {
  const parts = String(text).split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('**') && part.endsWith('**')) {
      return <strong key={idx}>{part.slice(2, -2)}</strong>;
    }
    if (part.startsWith('`') && part.endsWith('`')) {
      return (
        <code
          key={idx}
          className="cs-mono"
          style={{
            padding: '1px 5px',
            borderRadius: 4,
            background: 'var(--cs-bg-subtle)',
            fontSize: '0.8125rem',
          }}
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return part;
  });
}

function MarkdownMessage({ content }) {
  const blocks = String(content || '').split(/```([\s\S]*?)```/g);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, fontSize: '0.875rem', lineHeight: 1.6 }}>
      {blocks.map((block, bIdx) => {
        if (bIdx % 2 === 1) {
          const lines = block.split('\n');
          const codeBody = lines.length > 1 ? lines.slice(1).join('\n') : block;
          return (
            <pre
              key={bIdx}
              className="cs-mono"
              style={{
                padding: 12,
                borderRadius: 'var(--cs-radius-md)',
                background: 'var(--cs-bg-canvas)',
                border: '1px solid var(--cs-border-default)',
                overflowX: 'auto',
                fontSize: '0.8125rem',
                margin: 0,
              }}
            >
              {codeBody.trim()}
            </pre>
          );
        }

        return block.split('\n').map((line, lIdx) => {
          const trimmed = line.trim();
          if (!trimmed) return null;
          if (trimmed.startsWith('### ')) {
            return <h4 key={`${bIdx}-${lIdx}`} style={{ margin: '4px 0 0', fontSize: '0.9375rem' }}>{renderInline(trimmed.slice(4))}</h4>;
          }
          if (trimmed.startsWith('## ')) {
            return <h3 key={`${bIdx}-${lIdx}`} style={{ margin: '4px 0 0', fontSize: '1rem' }}>{renderInline(trimmed.slice(3))}</h3>;
          }
          if (trimmed.startsWith('- ') || trimmed.startsWith('* ')) {
            return (
              <div key={`${bIdx}-${lIdx}`} style={{ display: 'flex', gap: 8, paddingLeft: 6 }}>
                <span style={{ color: 'var(--cs-accent-text)' }}>•</span>
                <span>{renderInline(trimmed.slice(2))}</span>
              </div>
            );
          }
          return <p key={`${bIdx}-${lIdx}`} style={{ margin: 0, color: 'inherit' }}>{renderInline(trimmed)}</p>;
        });
      })}
    </div>
  );
}

export default function Assistant() {
  const { toast } = useToast();
  const [sessionId] = useState(() => `soc-${Date.now()}`);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const [liveSteps, setLiveSteps] = useState([]);
  const [pendingActions, setPendingActions] = useState([]);
  const [actionsLoading, setActionsLoading] = useState(true);
  const [actionBusyId, setActionBusyId] = useState(null);

  const bottomRef = useRef(null);

  const loadPendingActions = useCallback(async () => {
    setActionsLoading(true);
    try {
      const { data } = await client.get('/response-actions');
      const all = data?.actions || [];
      const awaiting = all.filter((a) =>
        ['PENDING', 'PENDING_APPROVAL', 'REQUESTED'].includes(String(a.status || '').toUpperCase())
      );
      setPendingActions(awaiting);
    } catch (_) {
      // Non-fatal if user role cannot read actions
    } finally {
      setActionsLoading(false);
    }
  }, []);

  useEffect(() => {
    loadPendingActions();
  }, [loadPendingActions]);

  useEffect(() => {
    const token = localStorage.getItem('cs_token');
    const socket = socketIO(getSocketUrl(), {
      auth: { token },
      transports: ['websocket', 'polling'],
    });
    socket.on(`agent:step:${sessionId}`, (step) => {
      setLiveSteps((prev) => [...prev.slice(-12), step]);
    });
    return () => socket.disconnect();
  }, [sessionId]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, sending]);

  const sendMessage = async (textOverride) => {
    const text = (textOverride ?? input).trim();
    if (!text || sending) return;

    setError('');
    setInput('');
    setLiveSteps([]);
    setMessages((prev) => [...prev, { id: `u-${Date.now()}`, role: 'user', content: text }]);
    setSending(true);

    try {
      const { data } = await client.post('/chatbot/message', { message: text, sessionId }, { timeout: 60000 });
      const replyText = data?.reply || data?.message || data?.response || 'No response received.';
      setMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: replyText,
          proposedActions: data?.proposedActions || (data?.proposedAction ? [data.proposedAction] : []),
        },
      ]);
      loadPendingActions();
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to reach AI Copilot.');
    } finally {
      setSending(false);
    }
  };

  const handleApproveAndExecute = async (actionId) => {
    setActionBusyId(actionId);
    try {
      await client.post(`/response-actions/${actionId}/approve`);
      await client.post(`/response-actions/${actionId}/execute`);
      toast({ title: 'Action approved & executed', message: `Response action ${actionId} completed.`, variant: 'success' });
      loadPendingActions();
    } catch (err) {
      toast({ title: 'Approval failed', message: err.response?.data?.error || 'Check permissions.', variant: 'error' });
    } finally {
      setActionBusyId(null);
    }
  };

  const handleReject = async (actionId) => {
    setActionBusyId(actionId);
    try {
      await client.post(`/response-actions/${actionId}/reject`, { reason: 'Rejected by human operator in AI Copilot' });
      toast({ title: 'Action rejected', message: `Response action ${actionId} cancelled.`, variant: 'info' });
      loadPendingActions();
    } catch (err) {
      toast({ title: 'Reject failed', message: err.response?.data?.error || 'Unable to reject.', variant: 'error' });
    } finally {
      setActionBusyId(null);
    }
  };

  const handleClear = async () => {
    try {
      await client.delete(`/chatbot/session/${sessionId}`);
    } catch (_) {}
    setMessages([]);
    setLiveSteps([]);
    setError('');
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-4)' }}>
      <PageHeader
        breadcrumb="Assistant / AI Copilot"
        title="AI Security Copilot"
        subtitle="Guarded SOC analysis with mandatory human approval before response execution."
        status={<Badge variant="accent" dot>Dual-Control Guarded</Badge>}
        actions={
          <Button variant="secondary" size="sm" onClick={handleClear} disabled={messages.length === 0}>
            Clear Chat
          </Button>
        }
      />

      {/* Awaiting Human Approval Queue */}
      {(actionsLoading || pendingActions.length > 0) && (
        <Card>
          <CardHeader
            title="Awaiting Human Approval"
            description="Proposed containment actions require explicit operator sign-off before execution."
            actions={<Badge variant="warning" dot>{pendingActions.length} Pending</Badge>}
          />
          <CardBody style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-2)' }}>
            {actionsLoading ? (
              <Skeleton height={64} />
            ) : (
              pendingActions.map((act) => (
                <div
                  key={act.id}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    flexWrap: 'wrap',
                    gap: 'var(--cs-space-2)',
                    padding: 12,
                    borderRadius: 'var(--cs-radius-md)',
                    background: 'var(--cs-bg-elevated)',
                    border: '1px solid var(--cs-sev-medium-border)',
                  }}
                >
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <Badge variant="warning" dot>Awaiting human approval</Badge>
                      <span className="cs-mono" style={{ fontWeight: 600, fontSize: '0.875rem' }}>
                        {act.actionType || act.type}
                      </span>
                    </div>
                    <div className="cs-mono" style={{ fontSize: '0.75rem', color: 'var(--cs-text-secondary)', marginTop: 4 }}>
                      {JSON.stringify(act.parameters || {})}
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={actionBusyId === act.id}
                      onClick={() => handleReject(act.id)}
                    >
                      Reject
                    </Button>
                    <Button
                      size="sm"
                      variant="primary"
                      loading={actionBusyId === act.id}
                      onClick={() => handleApproveAndExecute(act.id)}
                    >
                      Approve &amp; Execute
                    </Button>
                  </div>
                </div>
              ))
            )}
          </CardBody>
        </Card>
      )}

      {/* Chat Container */}
      <Card>
        <CardBody style={{ display: 'flex', flexDirection: 'column', gap: 'var(--cs-space-3)', minHeight: 380, maxHeight: 540, overflowY: 'auto' }}>
          {messages.length === 0 ? (
            <EmptyState
              title="Start an investigation with Cyber Sentinel Copilot"
              description="Ask about live host threats, network ports, CISA KEV advisories, or incident containment."
              action={
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, justifyContent: 'center', marginTop: 8 }}>
                  {QUICK_PROMPTS.map((q) => (
                    <Button key={q} size="sm" variant="secondary" onClick={() => sendMessage(q)}>
                      {q}
                    </Button>
                  ))}
                </div>
              }
            />
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                style={{
                  alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start',
                  maxWidth: '85%',
                  padding: '12px 14px',
                  borderRadius: 'var(--cs-radius-card)',
                  background: msg.role === 'user' ? 'var(--cs-accent-muted)' : 'var(--cs-bg-elevated)',
                  border: `1px solid ${msg.role === 'user' ? 'var(--cs-accent-border)' : 'var(--cs-border-default)'}`,
                }}
              >
                <div style={{ fontSize: '0.7rem', fontWeight: 600, color: 'var(--cs-text-muted)', marginBottom: 4, textTransform: 'uppercase' }}>
                  {msg.role === 'user' ? 'Operator' : 'AI Copilot'}
                </div>
                <MarkdownMessage content={msg.content} />
              </div>
            ))
          )}

          {sending && (
            <div style={{ padding: 12, borderRadius: 'var(--cs-radius-card)', background: 'var(--cs-bg-elevated)', border: '1px solid var(--cs-border-subtle)' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--cs-text-secondary)', marginBottom: 6 }}>
                Analyzing telemetry… {liveSteps.length > 0 ? `(${liveSteps[liveSteps.length - 1]?.tool || 'reasoning'})` : ''}
              </div>
              <Skeleton height={14} width="65%" />
            </div>
          )}

          {error && (
            <div className="cs-alert cs-alert--error" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
              <span>{error}</span>
              <Button size="sm" variant="secondary" onClick={() => setError('')}>Dismiss</Button>
            </div>
          )}
          <div ref={bottomRef} />
        </CardBody>

        <CardFooter>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            style={{ display: 'flex', gap: 'var(--cs-space-2)', width: '100%' }}
          >
            <input
              type="text"
              className="cs-input"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about active threats, open ports, CVEs, or request containment…"
              disabled={sending}
              style={{ flex: 1 }}
            />
            <Button type="submit" variant="primary" loading={sending} disabled={!input.trim()}>
              Send
            </Button>
          </form>
        </CardFooter>
      </Card>
    </div>
  );
}
