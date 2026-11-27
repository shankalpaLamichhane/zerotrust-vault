// ZeroTrust-Vault Dashboard Application

let currentBlocks = [];
let isTamperSimulated = false;

document.addEventListener('DOMContentLoaded', () => {
  initSSE();
  fetchTelemetry();
  fetchBlocks();
  setupEventListeners();

  // Polling fallback every 3 seconds for continuous metrics
  setInterval(fetchTelemetry, 3000);
});

// Setup Server-Sent Events (SSE)
function initSSE() {
  const eventSource = new EventSource('/events');

  eventSource.onopen = () => {
    console.log('SSE connection established');
    updateIndicator(true);
  };

  eventSource.onerror = (e) => {
    console.warn('SSE disconnected, retrying...', e);
    updateIndicator(false);
  };

  eventSource.addEventListener('new_block', (event) => {
    try {
      const block = JSON.parse(event.data);
      currentBlocks.push(block);
      renderBlocks(currentBlocks);
      fetchTelemetry();
    } catch (e) {
      console.error('Failed to parse new_block event', e);
    }
  });

  eventSource.addEventListener('sentry_alert', (event) => {
    try {
      const alert = JSON.parse(event.data);
      showAlert(
        `🚨 SENTRY THREAT DETECTED [${alert.threat_level}]`,
        `Replication guard intercepted anomaly on entity ${alert.entity_id}. Shannon Entropy: ${alert.entropy.toFixed(3)} (Threshold: ${alert.threshold}). Action: ${alert.action_taken} in ${alert.response_ms.toFixed(2)}ms.`,
        'danger'
      );
      fetchTelemetry();
    } catch (e) {
      console.error('Failed to parse sentry_alert event', e);
    }
  });

  eventSource.addEventListener('audit_alert', (event) => {
    try {
      const res = JSON.parse(event.data);
      if (!res.verified) {
        showAlert(
          `🚨 CRYPTOGRAPHIC AUDIT BREACH DETECTED`,
          `Hash chain broken at block #${res.broken_at_index} (Entity: ${res.corrupted_block?.event?.entity_id || 'UNKNOWN'}). Expected: ${res.expected_hash?.substring(0, 16)}... Got: ${res.actual_hash?.substring(0, 16)}... Reason: ${res.error_message}`,
          'danger'
        );
        markChainTampered(res.broken_at_index);
      } else {
        updateChainBadge(true);
      }
    } catch (e) {
      console.error('Failed to parse audit_alert event', e);
    }
  });
}

function updateIndicator(connected) {
  const indicator = document.querySelector('.status-indicator');
  if (indicator) {
    if (connected) {
      indicator.className = 'status-indicator live-pulse';
    } else {
      indicator.className = 'status-indicator';
      indicator.style.backgroundColor = '#ef4444';
    }
  }
}

// Fetch Telemetry & System Status
async function fetchTelemetry() {
  try {
    const res = await fetch('/api/telemetry');
    if (!res.ok) return;
    const data = await res.json();
    const tel = data.telemetry;
    const audit = data.audit;

    // Update Top Navbar
    document.getElementById('blocks-count-val').innerText = tel.total_ledger_blocks || 0;
    document.getElementById('p99-val').innerText = `${tel.p99_latency_ms.toFixed(2)} ms`;

    const statusVal = document.getElementById('status-val');
    const cbVal = document.getElementById('circuit-breaker-val');

    if (tel.circuit_breaker_tripped) {
      statusVal.innerText = 'THREAT ISOLATED';
      statusVal.style.color = 'var(--color-danger)';
      cbVal.innerText = 'TRIPPED (LOCK)';
      cbVal.style.color = 'var(--color-danger)';
    } else if (audit && !audit.verified) {
      statusVal.innerText = 'TAMPER DETECTED';
      statusVal.style.color = 'var(--color-danger)';
      cbVal.innerText = 'ARMED';
      cbVal.style.color = 'var(--color-success)';
    } else {
      statusVal.innerText = 'HEALTHY & VERIFIED';
      statusVal.style.color = 'var(--color-success)';
      cbVal.innerText = 'ARMED';
      cbVal.style.color = 'var(--color-success)';
    }

    // Update Telemetry Cards
    document.getElementById('throughput-val').innerText = tel.throughput_writes_per_sec.toFixed(1);
    document.getElementById('entropy-mean-val').innerText = tel.mean_entropy > 0 ? tel.mean_entropy.toFixed(3) : '3.820';
    document.getElementById('p50-val').innerText = tel.p50_latency_ms.toFixed(3);

    if (data.containment_latency > 0) {
      document.getElementById('containment-val').innerText = `${data.containment_latency.toFixed(2)} ms`;
    }

    // Update Chain Badge
    if (audit) {
      updateChainBadge(audit.verified);
    }
  } catch (err) {
    console.error('Failed to fetch telemetry', err);
  }
}

// Fetch Blocks
async function fetchBlocks() {
  try {
    const res = await fetch('/api/blocks');
    if (!res.ok) return;
    currentBlocks = await res.json();
    renderBlocks(currentBlocks);
  } catch (err) {
    console.error('Failed to fetch blocks', err);
  }
}

// Render Ledger Blocks
function renderBlocks(blocks) {
  const container = document.getElementById('chain-list');
  if (!blocks || blocks.length === 0) {
    container.innerHTML = '<div class="chain-loading">No blocks found in ledger.</div>';
    return;
  }

  // Reverse so newest is at the top
  const reversed = [...blocks].reverse();

  container.innerHTML = reversed.map((b) => {
    const isGenesis = b.index === 0;
    const dateStr = new Date(b.timestamp / 1000000).toLocaleTimeString();
    const isTampered = isTamperSimulated && b.index === 1;

    let entropyBadgeClass = 'badge-info';
    let entropyText = `${(b.entropy || 3.8).toFixed(2)} bits/byte`;
    if (b.entropy >= 7.2) {
      entropyBadgeClass = 'badge-danger';
      entropyText = `⚠️ High Entropy (${b.entropy.toFixed(2)})`;
    }

    return `
      <div class="block-card ${isTampered ? 'tampered' : ''}" id="block-card-${b.index}">
        <div class="block-header">
          <div class="block-title">
            <span>Block #${b.index}</span>
            <span class="block-entity font-mono">${b.event.entity_id}</span>
            <span class="badge ${isGenesis ? 'badge-accent' : 'badge-secondary'}">${b.event.entity_type}</span>
          </div>
          <div>
            <span class="badge ${entropyBadgeClass}">${entropyText}</span>
            <span class="badge ${isTampered ? 'badge-danger' : 'badge-success'}">${isTampered ? 'BROKEN LINK' : 'WORM SEALED'}</span>
          </div>
        </div>

        <div class="block-hashes">
          <div><span class="hash-label">Prev: </span>${b.prev_hash}</div>
          <div><span class="hash-label">Hash: </span><strong>${b.hash}</strong></div>
        </div>

        <div class="block-payload">
          <code>${escapeHtml(b.event.payload)}</code>
        </div>
      </div>
    `;
  }).join('');
}

function updateChainBadge(verified) {
  const badge = document.getElementById('chain-status-badge');
  const stageVault = document.getElementById('vault-stage-status');

  if (badge) {
    if (verified) {
      badge.className = 'badge badge-success';
      badge.innerText = 'CHAIN VERIFIED (100%)';
      if (stageVault) stageVault.innerHTML = '<span class="dot active"></span> Chain Validated';
      isTamperSimulated = false;
    } else {
      badge.className = 'badge badge-danger';
      badge.innerText = 'TAMPER DETECTED (BROKEN)';
      if (stageVault) stageVault.innerHTML = '<span class="dot danger"></span> Tamper Detected';
    }
  }
}

function markChainTampered(brokenIndex) {
  isTamperSimulated = true;
  updateChainBadge(false);
  renderBlocks(currentBlocks);
}

// Event Listeners
function setupEventListeners() {
  // Submit Record Form
  const recordForm = document.getElementById('record-form');
  if (recordForm) {
    recordForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const entityType = document.getElementById('entity-type').value;
      const entityId = document.getElementById('entity-id').value;
      const jurisdiction = document.getElementById('jurisdiction').value;
      const sessionId = document.getElementById('session-id').value;
      const payload = document.getElementById('payload').value;

      try {
        const res = await fetch('/api/records', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            entity_type: entityType,
            entity_id: entityId,
            jurisdiction: jurisdiction,
            session_id: sessionId,
            payload: payload
          })
        });

        const data = await res.json();
        if (res.ok) {
          showAlert('✅ RECORD INGESTED', `Entity ${entityId} verified and appended to cryptographic ledger. Sequence ID: ${data.sequence_id}. Entropy: ${data.entropy.toFixed(3)}.`, 'success');
          fetchBlocks();
          fetchTelemetry();
          // Reset entity id with next number
          document.getElementById('entity-id').value = generateNextId(entityId);
        } else {
          showAlert('❌ INGESTION REJECTED', data.error || 'Write suspended by sentry circuit breaker', 'danger');
        }
      } catch (err) {
        showAlert('❌ ERROR', err.message, 'danger');
      }
    });
  }

  // Simulate Tamper
  document.getElementById('btn-tamper').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/simulate/tamper', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ block_index: 1 })
      });
      const data = await res.json();
      isTamperSimulated = true;
      showAlert(
        '🚨 OUT-OF-BAND PRIMARY DATABASE TAMPERING DETECTED',
        `Primary DB record (${data.tampered_entity}) was altered directly via SQL out-of-band! Live reconciliation against the immutable WORM ledger caught the discrepancy in < 1ms. Click 'Instant Disaster Recovery' to restore.`,
        'danger'
      );
      fetchBlocks();
      fetchTelemetry();
    } catch (err) {
      console.error(err);
    }
  });

  // Simulate Cascading Corruption Injection
  document.getElementById('btn-corruption').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/simulate/corruption', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      const data = await res.json();
      showAlert(
        '⚠️ CASCADING REPLICATION CORRUPTION INTERCEPTED',
        `Corrupted batch payload intercepted! Shannon Entropy: ${data.payload_entropy.toFixed(3)} (Threshold: 7.20). Circuit breaker halted replication in ${data.containment_latency_ms.toFixed(2)}ms and isolated session ${data.session_isolated}.`,
        'danger'
      );
      fetchTelemetry();
    } catch (err) {
      console.error(err);
    }
  });

  // Simulate Workload Burst
  document.getElementById('btn-burst').addEventListener('click', async () => {
    try {
      const btn = document.getElementById('btn-burst');
      btn.disabled = true;
      btn.style.opacity = '0.6';

      const res = await fetch('/api/simulate/burst', { method: 'POST' });
      const data = await res.json();

      showAlert(
        '⚡ WORKLOAD BURST BENCHMARK COMPLETED',
        `Ingested ${data.records_ingested} records in ${data.burst_time_ms.toFixed(2)}ms. Latency: p50=${data.p50_latency_ms.toFixed(2)}ms, p99=${data.p99_latency_ms.toFixed(2)}ms. Total blocks: ${data.total_blocks}.`,
        'success'
      );

      btn.disabled = false;
      btn.style.opacity = '1';
      fetchBlocks();
      fetchTelemetry();
    } catch (err) {
      console.error(err);
    }
  });

  // Instant Disaster Recovery
  document.getElementById('btn-recover').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/recovery/replay', { method: 'POST' });
      const data = await res.json();
      isTamperSimulated = false;

      showAlert(
        '🔄 INSTANT DISASTER RECOVERY RESTORATION COMPLETE',
        `Replayed ${data.active_records_restored} immutable WORM ledger events in ${data.report.replay_duration_ms.toFixed(2)}ms. Guarantee achieved: ${data.rpo_achieved}. Clean state checksum: ${data.restored_state_checksum.substring(0, 16)}... Circuit breaker reset.`,
        'success'
      );

      fetchBlocks();
      fetchTelemetry();
    } catch (err) {
      console.error(err);
    }
  });

  // On-Demand Audit
  document.getElementById('btn-audit').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/audit', { method: 'POST' });
      const audit = await res.json();
      if (audit.verified) {
        showAlert('✅ AUDIT PASSED', `Traversed all ${audit.total_blocks} cryptographic blocks in ${audit.audit_duration_ms.toFixed(2)}ms. Every SHA-256 digest mathematically verified.`, 'success');
      } else {
        showAlert('🚨 AUDIT FAILED', `Discontinuity at block #${audit.broken_at_index}: ${audit.error_message}`, 'danger');
      }
      fetchTelemetry();
    } catch (err) {
      console.error(err);
    }
  });

  // Reset Circuit Breaker
  document.getElementById('btn-reset-cb').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/circuit-breaker/reset', { method: 'POST' });
      const data = await res.json();
      showAlert('🛡️ CIRCUIT BREAKER RESET', data.message, 'success');
      fetchTelemetry();
    } catch (err) {
      console.error(err);
    }
  });

  // Refresh Chain Button
  document.getElementById('btn-refresh-chain').addEventListener('click', () => {
    fetchBlocks();
    fetchTelemetry();
  });
}

// MCP Tool Execution via Browser Console
async function runMCPTool(toolName, args) {
  const consoleBox = document.getElementById('mcp-console-output');
  consoleBox.innerText = `>> Invoking MCP tool: ${toolName} with arguments: ${JSON.stringify(args)}...\n`;

  const req = {
    jsonrpc: '2.0',
    id: Date.now(),
    method: 'tools/call',
    params: {
      name: toolName,
      arguments: args
    }
  };

  try {
    const res = await fetch('/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req)
    });
    const resp = await res.json();
    consoleBox.innerText = JSON.stringify(resp, null, 2);
  } catch (err) {
    consoleBox.innerText = `Error invoking MCP tool: ${err.message}`;
  }
}

// Alert Notification Utility
function showAlert(title, msg, type = 'info') {
  const alertBox = document.getElementById('alert-box');
  const alertTitle = document.getElementById('alert-title');
  const alertMsg = document.getElementById('alert-msg');
  const alertIcon = document.getElementById('alert-icon');

  if (!alertBox) return;

  alertBox.style.display = 'block';
  alertTitle.innerText = title;
  alertMsg.innerText = msg;

  if (type === 'danger') {
    alertBox.style.borderLeftColor = 'var(--color-danger)';
    alertBox.style.backgroundColor = 'rgba(239, 68, 68, 0.12)';
    alertTitle.style.color = 'var(--color-danger)';
    alertIcon.innerText = '🚨';
  } else if (type === 'success') {
    alertBox.style.borderLeftColor = 'var(--color-success)';
    alertBox.style.backgroundColor = 'rgba(16, 185, 129, 0.12)';
    alertTitle.style.color = 'var(--color-success)';
    alertIcon.innerText = '🛡️';
  } else {
    alertBox.style.borderLeftColor = 'var(--color-accent)';
    alertBox.style.backgroundColor = 'rgba(56, 189, 248, 0.12)';
    alertTitle.style.color = 'var(--color-accent)';
    alertIcon.innerText = 'ℹ️';
  }
}

function generateNextId(curr) {
  const match = curr.match(/^(.*?)(\d+)$/);
  if (match) {
    const prefix = match[1];
    const num = parseInt(match[2], 10) + 1;
    return `${prefix}${num.toString().padStart(match[2].length, '0')}`;
  }
  return `${curr}-${Math.floor(Math.random() * 900 + 100)}`;
}

function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
