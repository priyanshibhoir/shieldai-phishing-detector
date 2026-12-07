const API_BASE = 'http://127.0.0.1:8000';

const contentInput = document.getElementById('content-input');
const charCount = document.getElementById('char-count');
const scanBtn = document.getElementById('scan-btn');
const errorBox = document.getElementById('error-box');
const resultsPanel = document.getElementById('results-panel');

const SAMPLES = {
  phish:
    'URGENT: Your SBI KYC has expired! Click http://192.168.1.45/sbi-verify.xyz within 2 hours or your account will be blocked.',
  spoof:
    'Security Alert: Unusual sign-in on HDFC NetBanking. Verify immediately at https://hdfc.secure-login@account-update-portal.com/auth',
  safe:
    'Rs. 450.00 debited from A/c **4821 on 05-12-26 via UPI Ref 634910284712. If not done by you, call 1800-11-1109.',
};

document.getElementById('sample-phish').addEventListener('click', () => {
  contentInput.value = SAMPLES.phish;
  updateCharCount();
});
document.getElementById('sample-spoof').addEventListener('click', () => {
  contentInput.value = SAMPLES.spoof;
  updateCharCount();
});
document.getElementById('sample-safe').addEventListener('click', () => {
  contentInput.value = SAMPLES.safe;
  updateCharCount();
});

function updateCharCount() {
  charCount.textContent = `${contentInput.value.length.toLocaleString()} / 10,000 chars`;
}
contentInput.addEventListener('input', updateCharCount);

function renderList(el, items, emptyText) {
  el.innerHTML = '';
  if (!items || items.length === 0) {
    const li = document.createElement('li');
    li.textContent = emptyText;
    li.style.color = '#9ca3af';
    el.appendChild(li);
    return;
  }
  items.forEach((item) => {
    const li = document.createElement('li');
    li.textContent = item;
    el.appendChild(li);
  });
}

function renderResults(data) {
  const { heuristics, ai_analysis } = data;

  const banner = document.getElementById('verdict-banner');
  banner.className = `verdict-banner ${ai_analysis.verdict}`;
  document.getElementById('verdict-text').textContent = ai_analysis.verdict;
  document.getElementById('risk-score').textContent = String(ai_analysis.risk_score);

  document.getElementById('ai-explanation').textContent = ai_analysis.explanation;
  document.getElementById('recommended-action').textContent = ai_analysis.recommended_action;
  renderList(
    document.getElementById('red-flags-list'),
    ai_analysis.red_flags,
    'No malicious red flags detected.'
  );

  document.getElementById('heuristic-points').textContent = String(heuristics.heuristic_risk_points);
  renderList(
    document.getElementById('tech-flags-list'),
    heuristics.technical_flags,
    'No suspicious URL structure detected.'
  );
  renderList(
    document.getElementById('urls-list'),
    heuristics.extracted_urls,
    'No URLs found in text.'
  );

  const kwContainer = document.getElementById('keywords-container');
  kwContainer.innerHTML = '';
  if (!heuristics.urgency_keywords_found || heuristics.urgency_keywords_found.length === 0) {
    kwContainer.innerHTML = '<span style="color:#9ca3af;font-size:0.85rem;">None detected</span>';
  } else {
    heuristics.urgency_keywords_found.forEach((kw) => {
      const span = document.createElement('span');
      span.className = 'tag';
      span.textContent = kw;
      kwContainer.appendChild(span);
    });
  }

  resultsPanel.classList.remove('hidden');
}

scanBtn.addEventListener('click', async () => {
  const text = contentInput.value.trim();
  errorBox.classList.add('hidden');

  if (text.length < 5) {
    errorBox.textContent = 'Please enter at least 5 characters to analyze.';
    errorBox.classList.remove('hidden');
    return;
  }

  scanBtn.disabled = true;
  scanBtn.textContent = 'Scanning with Hybrid Engine...';

  try {
    const response = await fetch(`${API_BASE}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: text }),
    });

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      throw new Error(errData.detail || `Server error (${response.status})`);
    }

    const data = await response.json();
    renderResults(data);
  } catch (err) {
    errorBox.textContent =
      err instanceof Error ? err.message : 'Could not connect to backend. Is FastAPI running on port 8000?';
    errorBox.classList.remove('hidden');
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Analyze Threat';
  }
});
const HISTORY_KEY = 'shieldai_scan_history';
const historyPanel = document.getElementById('history-panel');
const historyList = document.getElementById('history-list');

function loadHistory() {
  const items = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
  if (items.length === 0) {
    historyPanel.classList.add('hidden');
    return;
  }
  historyPanel.classList.remove('hidden');
  historyList.innerHTML = '';
  items.forEach((item) => {
    const li = document.createElement('li');
    li.className = 'history-item';
    li.innerHTML = `
      <span class="history-snippet">${item.snippet}</span>
      <span><span class="pill ${item.verdict}">${item.verdict}</span> (${item.score}/100)</span>
    `;
    historyList.appendChild(li);
  });
}

function saveToHistory(text, data) {
  const items = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
  items.unshift({
    snippet: text.slice(0, 75) + (text.length > 75 ? '...' : ''),
    verdict: data.ai_analysis.verdict,
    score: data.ai_analysis.risk_score,
  });
  localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 5)));
  loadHistory();
}

document.getElementById('clear-history-btn').addEventListener('click', () => {
  localStorage.removeItem(HISTORY_KEY);
  loadHistory();
});

// Hook into renderResults automatically
const originalRenderResults = renderResults;
renderResults = function (data) {
  originalRenderResults(data);
  saveToHistory(contentInput.value.trim(), data);
};

loadHistory();