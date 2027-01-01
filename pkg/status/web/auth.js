const $ = (id) => document.getElementById(id);

const el = (tag, cls = '', text = '') => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text) node.textContent = text;
  return node;
};

const state = {
  enabled: false,
  initialized: false,
  authenticated: true,
  authType: 'none',
  username: null,
  scope: 'admin',
  permissions: {
    protect_metrics: false,
    protect_plugins: true,
    protect_status: true,
  },
  staticTokensCount: 0,
};

let callbacks = {
  onAuthenticated: null,
  onAuthChange: null,
};
let bound = false;
let setupStep = 1;
let pendingRevokeId = null;

function buildSnapshot() {
  return {
    enabled: state.enabled,
    initialized: state.initialized,
    authenticated: state.authenticated,
    authType: state.authType,
    username: state.username,
    scope: state.scope,
    canWrite: !state.enabled || (state.authenticated && state.scope === 'admin'),
    permissions: { ...state.permissions },
    staticTokensCount: state.staticTokensCount,
  };
}

export function getAuthState() {
  return buildSnapshot();
}

function notifyChange() {
  if (typeof callbacks.onAuthChange === 'function') {
    callbacks.onAuthChange(buildSnapshot());
  }
}

function notifyAuthenticated() {
  notifyChange();
  if (typeof callbacks.onAuthenticated === 'function') {
    callbacks.onAuthenticated(buildSnapshot());
  }
}

function applyStatusPayload(data) {
  state.enabled = Boolean(data.enabled);
  state.initialized = Boolean(data.initialized);
  state.authenticated = Boolean(data.authenticated);
  state.authType = data.auth_type || 'none';
  state.username = data.username ?? null;
  state.scope = data.scope ?? null;
  state.staticTokensCount = Number(data.static_tokens_count || 0);
  if (data.permissions && typeof data.permissions === 'object') {
    state.permissions = {
      protect_metrics: Boolean(data.permissions.protect_metrics),
      protect_plugins: Boolean(data.permissions.protect_plugins),
      protect_status: Boolean(data.permissions.protect_status),
    };
  }
}

function setDisabledState() {
  state.enabled = false;
  state.initialized = false;
  state.authenticated = true;
  state.authType = 'none';
  state.username = null;
  state.scope = 'admin';
  state.permissions = {
    protect_metrics: false,
    protect_plugins: false,
    protect_status: false,
  };
  state.staticTokensCount = 0;
}

async function fetchStatus() {
  try {
    const resp = await fetch('/api/auth/status', {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
    if (!resp.ok) {
      setDisabledState();
      return false;
    }
    const contentType = resp.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      setDisabledState();
      return false;
    }
    const data = await resp.json();
    if (!data || !data.enabled) {
      setDisabledState();
      return false;
    }
    applyStatusPayload(data);
    return true;
  } catch {
    setDisabledState();
    return false;
  }
}

async function readJsonSafe(resp) {
  try {
    return await resp.json();
  } catch {
    return null;
  }
}

function translateApiError(raw, fallback) {
  if (!raw || typeof raw !== 'string') return fallback;
  const map = {
    'already initialized': '系统已完成初始化，请直接登录',
    'username must be 1 to 64 printable characters': '用户名须为 1–64 个可见字符',
    'name must be 1 to 64 printable characters': '名称须为 1–64 个可见字符',
    'password must be 8 to 128 characters': '密码长度须为 8–128 位字符',
    'invalid credentials': '凭证无效，请检查后重试',
    'invalid current password': '当前密码不正确',
    'admin user not initialized': '尚未初始化管理员账号',
    'admin permission required': '该操作需要管理员权限',
    'authentication required': '登录已过期或尚未认证，请重新登录',
    'cross-origin request denied': '跨站请求被拒绝，请刷新页面后重试',
    'token not found': '该 Token 不存在或已被吊销',
    'failed to save auth state': '保存认证配置失败，请检查服务端文件权限',
  };
  return map[raw] || fallback;
}

function formatTimestamp(sec) {
  if (!sec) return '未使用';
  const date = new Date(sec * 1000);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function makeCurlSnippet(token) {
  const origin = window.location?.origin || 'http://127.0.0.1:9090';
  return `curl -H "Authorization: Bearer ${token}" "${origin}/status/graph"`;
}

async function copyText(text, button) {
  let ok = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = false;
    }
  }
  if (!ok) {
    const area = el('textarea', 'sr-only');
    area.value = text;
    area.setAttribute('readonly', '');
    document.body.append(area);
    area.select();
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    area.remove();
  }
  if (button && ok) {
    const label = button.querySelector('span') || button;
    const prev = label.textContent;
    label.textContent = '已复制';
    button.classList.add('copied');
    setTimeout(() => {
      label.textContent = prev;
      button.classList.remove('copied');
    }, 1800);
  }
  return ok;
}

function setAlert(element, message = '', kind = 'error') {
  if (!element) return;
  element.hidden = !message;
  element.textContent = message;
  element.className = 'auth-alert' + (message ? ` auth-alert-${kind}` : '');
}

function updateTopbar() {
  const bar = $('authBar');
  if (!bar) return;
  if (!state.enabled || !state.authenticated) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;
  $('authUser').textContent = state.username || '已认证';
  const roleEl = $('authRole');
  const isAdmin = state.scope === 'admin';
  roleEl.textContent = isAdmin ? '管理员' : '只读';
  roleEl.className = 'role-badge ' + (isAdmin ? 'role-admin' : 'role-read');
  $('openAuthModal').hidden = !isAdmin;
}

function hideGate() {
  const gate = $('authGate');
  if (gate) gate.hidden = true;
  document.body.classList.remove('auth-locked');
}

function showSetupGate() {
  const gate = $('authGate');
  if (!gate) return;
  $('authGateTitle').textContent = '初始化管理控制台';
  $('setupView').hidden = false;
  $('loginView').hidden = true;
  setAlert($('setupError'), '');
  $('setupProtectStatus').checked = state.permissions.protect_status;
  $('setupProtectPlugins').checked = state.permissions.protect_plugins;
  $('setupProtectMetrics').checked = state.permissions.protect_metrics;
  $('setupSwitchLogin').hidden = state.staticTokensCount <= 0;
  setWizardStep(1);
  validateStep1(false);
  gate.hidden = false;
  document.body.classList.add('auth-locked');
  $('setupUsername').focus();
}

function showLoginGate(message = '') {
  const gate = $('authGate');
  if (!gate) return;
  $('authGateTitle').textContent = '登录管理控制台';
  $('setupView').hidden = true;
  $('loginView').hidden = false;
  const allowBackToSetup = !state.initialized;
  $('loginBackToSetup').hidden = !allowBackToSetup;
  $('loginTokenBackToSetup').hidden = !allowBackToSetup;
  selectLoginTab(state.initialized ? 'password' : 'token');
  setAlert($('loginError'), message, 'error');
  gate.hidden = false;
  document.body.classList.add('auth-locked');
  if (state.initialized) {
    $('loginUsername').focus();
  } else {
    $('loginToken').focus();
  }
}

function setWizardStep(step) {
  setupStep = step;
  $('setupFormStep1').hidden = step !== 1;
  $('setupFormStep2').hidden = step !== 2;
  $('setupStep3').hidden = step !== 3;
  for (const n of [1, 2, 3]) {
    const item = $(`wizardStep${n}`);
    item.classList.toggle('is-active', n === step);
    item.classList.toggle('is-done', n < step);
    if (n === step) {
      item.setAttribute('aria-current', 'step');
    } else {
      item.removeAttribute('aria-current');
    }
  }
  setAlert($('setupError'), '');
}

function validateStep1(showError = false) {
  const userRaw = $('setupUsername').value.trim();
  const pass = $('setupPassword').value;
  const confirm = $('setupPasswordConfirm').value;

  const userOk =
    userRaw.length >= 1 &&
    Array.from(userRaw).length <= 64 &&
    !/[\u0000-\u001f\u007f]/.test(userRaw);
  const passLenOk = Array.from(pass).length >= 8 && Array.from(pass).length <= 128;
  const matchOk = pass.length > 0 && pass === confirm;

  $('valUser').className = userOk ? 'is-ok' : '';
  $('valPassLen').className = passLenOk ? 'is-ok' : '';
  $('valPassMatch').className = matchOk ? 'is-ok' : '';

  if (!showError) return userOk && passLenOk && matchOk;
  if (!userOk) {
    setAlert($('setupError'), '请输入有效的管理员用户名（1–64 个可见字符）。');
    $('setupUsername').focus();
    return false;
  }
  if (!passLenOk) {
    setAlert($('setupError'), '管理员密码长度须为 8–128 位字符。');
    $('setupPassword').focus();
    return false;
  }
  if (!matchOk) {
    setAlert($('setupError'), '两次输入的密码不一致，请重新确认。');
    $('setupPasswordConfirm').focus();
    return false;
  }
  setAlert($('setupError'), '');
  return true;
}

function selectLoginTab(tab) {
  const isPassword = tab === 'password';
  $('loginTabPassword').setAttribute('aria-selected', String(isPassword));
  $('loginTabToken').setAttribute('aria-selected', String(!isPassword));
  $('loginPanelPassword').hidden = !isPassword;
  $('loginPanelToken').hidden = isPassword;
  setAlert($('loginError'), '');
}

function selectModalTab(tab) {
  const tabs = [
    ['tokens', 'modalTabTokens', 'modalPanelTokens'],
    ['perms', 'modalTabPerms', 'modalPanelPerms'],
    ['password', 'modalTabPassword', 'modalPanelPassword'],
  ];
  for (const [key, btnId, panelId] of tabs) {
    const active = key === tab;
    $(btnId).setAttribute('aria-selected', String(active));
    $(panelId).hidden = !active;
  }
  if (tab === 'tokens') loadTokens();
  if (tab === 'perms') loadPermissions();
}

function renderTokensList(tokens, staticTokens) {
  const container = $('tokenList');
  container.replaceChildren();
  $('tokenCount').textContent = `共 ${tokens.length} 个`;

  if (!tokens.length) {
    container.append(el('p', 'token-empty', '尚未创建持久化 API Token，可在上方表单中立即生成。'));
  } else {
    for (const item of tokens) {
      const row = el('div', 'token-row');
      const main = el('div', 'token-main');

      const titleLine = el('div', 'token-title-line');
      titleLine.append(el('strong', '', item.name));
      const scopeBadge = el(
        'span',
        'role-badge ' + (item.scope === 'admin' ? 'role-admin' : 'role-read'),
        item.scope === 'admin' ? '管理员' : '只读',
      );
      titleLine.append(scopeBadge);
      main.append(titleLine);

      const meta = el('div', 'token-meta');
      meta.append(
        el('code', 'token-prefix', `${item.prefix}…`),
        el('span', '', `创建于 ${formatTimestamp(item.created_at)}`),
        el('span', '', `最近使用：${formatTimestamp(item.last_used_at)}`),
      );
      main.append(meta);
      row.append(main);

      const actions = el('div', 'token-row-actions');
      if (pendingRevokeId === item.id) {
        const confirmBtn = el('button', 'auth-btn-danger', '确认吊销');
        confirmBtn.type = 'button';
        confirmBtn.onclick = () => revokeToken(item.id, confirmBtn);
        const cancelBtn = el('button', 'auth-btn-secondary', '取消');
        cancelBtn.type = 'button';
        cancelBtn.onclick = () => {
          pendingRevokeId = null;
          renderTokensList(tokens, staticTokens);
        };
        actions.append(confirmBtn, cancelBtn);
      } else {
        const revokeBtn = el('button', 'auth-btn-danger-ghost', '吊销');
        revokeBtn.type = 'button';
        revokeBtn.onclick = () => {
          pendingRevokeId = item.id;
          renderTokensList(tokens, staticTokens);
        };
        actions.append(revokeBtn);
      }
      row.append(actions);
      container.append(row);
    }
  }

  const staticSection = $('staticTokenSection');
  const staticContainer = $('staticTokenList');
  staticContainer.replaceChildren();
  staticSection.hidden = !staticTokens.length;
  for (const st of staticTokens) {
    const row = el('div', 'token-row token-row-static');
    const main = el('div', 'token-main');
    const titleLine = el('div', 'token-title-line');
    titleLine.append(
      el('strong', '', st.name),
      el(
        'span',
        'role-badge ' + (st.scope === 'admin' ? 'role-admin' : 'role-read'),
        st.scope === 'admin' ? '管理员' : '只读',
      ),
      el('span', 'role-badge role-static', '配置文件只读'),
    );
    main.append(titleLine);
    row.append(main);
    staticContainer.append(row);
  }
}

let cachedTokens = { tokens: [], staticTokens: [] };

async function loadTokens() {
  const container = $('tokenList');
  container.replaceChildren(el('p', 'token-empty', '正在加载 Token 列表…'));
  try {
    const resp = await authFetch('/api/auth/tokens');
    if (!resp.ok) {
      const err = await readJsonSafe(resp);
      setAlert($('tokenFeedback'), translateApiError(err?.error, '无法加载 API Token 列表'));
      container.replaceChildren();
      return;
    }
    const data = await resp.json();
    cachedTokens = {
      tokens: Array.isArray(data.tokens) ? data.tokens : [],
      staticTokens: Array.isArray(data.static_tokens) ? data.static_tokens : [],
    };
    renderTokensList(cachedTokens.tokens, cachedTokens.staticTokens);
  } catch {
    setAlert($('tokenFeedback'), '加载 API Token 列表失败，请检查网络连接');
    container.replaceChildren();
  }
}

async function revokeToken(id, btn) {
  btn.disabled = true;
  btn.textContent = '吊销中…';
  setAlert($('tokenFeedback'), '');
  try {
    const resp = await authFetch(`/api/auth/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (!resp.ok) {
      const err = await readJsonSafe(resp);
      setAlert($('tokenFeedback'), translateApiError(err?.error, '吊销 Token 失败'));
      pendingRevokeId = null;
      await loadTokens();
      return;
    }
    pendingRevokeId = null;
    setAlert($('tokenFeedback'), 'API Token 已吊销，立即失效。', 'success');
    await loadTokens();
  } catch {
    setAlert($('tokenFeedback'), '吊销请求失败，请稍后重试');
    btn.disabled = false;
    btn.textContent = '确认吊销';
  }
}

async function loadPermissions() {
  setAlert($('permsFeedback'), '');
  try {
    const resp = await authFetch('/api/auth/permissions');
    if (!resp.ok) {
      const err = await readJsonSafe(resp);
      setAlert($('permsFeedback'), translateApiError(err?.error, '无法读取权限策略'));
      return;
    }
    const perms = await resp.json();
    state.permissions = {
      protect_metrics: Boolean(perms.protect_metrics),
      protect_plugins: Boolean(perms.protect_plugins),
      protect_status: Boolean(perms.protect_status),
    };
    $('permProtectStatus').checked = state.permissions.protect_status;
    $('permProtectPlugins').checked = state.permissions.protect_plugins;
    $('permProtectMetrics').checked = state.permissions.protect_metrics;
  } catch {
    setAlert($('permsFeedback'), '读取权限策略失败，请检查网络连接');
  }
}

export function openAuthModal(initialTab = 'tokens') {
  if (!state.enabled || !state.authenticated || state.scope !== 'admin') return;
  const modal = $('authModal');
  if (!modal) return;
  pendingRevokeId = null;
  setAlert($('tokenFeedback'), '');
  setAlert($('permsFeedback'), '');
  setAlert($('passwordFeedback'), '');
  $('createdTokenBanner').hidden = true;
  selectModalTab(initialTab);
  if (!modal.open) modal.showModal();
}

function handleUnauthorized(initializedHint) {
  if (!state.enabled) return;
  if (typeof initializedHint === 'boolean') {
    state.initialized = initializedHint;
  }
  state.authenticated = false;
  state.authType = 'none';
  state.username = null;
  state.scope = null;
  const modal = $('authModal');
  if (modal?.open) modal.close();
  updateTopbar();
  if (!state.initialized) {
    showSetupGate();
  } else {
    showLoginGate('登录会话已过期或需要重新认证，请登录。');
  }
  notifyChange();
}

export async function authFetch(url, options = {}) {
  const { _skipAuthIntercept, ...fetchOpts } = options;
  const merged = {
    credentials: 'same-origin',
    ...fetchOpts,
  };
  const resp = await fetch(url, merged);
  if (resp.status === 401 && state.enabled && !_skipAuthIntercept) {
    const body = await readJsonSafe(resp.clone());
    handleUnauthorized(body?.initialized);
  }
  return resp;
}

function bindEvents() {
  if (bound) return;
  bound = true;

  // Step 1 live validation
  for (const id of ['setupUsername', 'setupPassword', 'setupPasswordConfirm']) {
    $(id).addEventListener('input', () => validateStep1(false));
  }

  $('setupCreateToken').addEventListener('change', (ev) => {
    $('setupTokenNameGroup').hidden = !ev.target.checked;
  });

  $('setupFormStep1').addEventListener('submit', (ev) => {
    ev.preventDefault();
    if (!validateStep1(true)) return;
    setWizardStep(2);
  });

  $('setupBackBtn').addEventListener('click', () => {
    setWizardStep(1);
  });

  $('setupSwitchLogin').addEventListener('click', () => {
    showLoginGate();
  });

  $('loginBackToSetup').addEventListener('click', () => {
    showSetupGate();
  });
  $('loginTokenBackToSetup').addEventListener('click', () => {
    showSetupGate();
  });

  $('setupFormStep2').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const submitBtn = $('setupSubmitBtn');
    const backBtn = $('setupBackBtn');
    setAlert($('setupError'), '');

    const createToken = $('setupCreateToken').checked;
    const tokenName = $('setupTokenName').value.trim();
    const payload = {
      username: $('setupUsername').value.trim(),
      password: $('setupPassword').value,
      create_initial_token: createToken,
      initial_token_name: createToken ? tokenName || '默认管理 Token' : null,
      permissions: {
        protect_status: $('setupProtectStatus').checked,
        protect_plugins: $('setupProtectPlugins').checked,
        protect_metrics: $('setupProtectMetrics').checked,
      },
    };

    submitBtn.disabled = true;
    backBtn.disabled = true;
    submitBtn.textContent = '正在初始化…';

    try {
      const resp = await fetch('/api/auth/setup', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await readJsonSafe(resp);
      if (!resp.ok) {
        if (resp.status === 409) {
          state.initialized = true;
          showLoginGate('管理员账号已存在，请直接登录。');
          return;
        }
        setAlert($('setupError'), translateApiError(data?.error, '初始化失败，请检查配置并重试'));
        return;
      }

      // Refresh full auth status from server (session cookie is now set)
      await fetchStatus();
      updateTopbar();

      // Clear sensitive password fields
      $('setupPassword').value = '';
      $('setupPasswordConfirm').value = '';

      const enabledPerms = [];
      if (data.permissions?.protect_status) enabledPerms.push('状态与追踪');
      if (data.permissions?.protect_plugins) enabledPerms.push('插件与缓存管理');
      if (data.permissions?.protect_metrics) enabledPerms.push('监控指标');
      const permText = enabledPerms.length ? `已开启保护：${enabledPerms.join('、')}` : '当前未开启端点认证保护';
      $('setupDoneSummary').textContent = `管理员「${data.username}」已就绪，${permText}。`;

      if (data.initial_token) {
        $('setupTokenValue').textContent = data.initial_token;
        $('setupCurlValue').textContent = makeCurlSnippet(data.initial_token);
        $('setupTokenResult').hidden = false;
        $('setupNoTokenNote').hidden = true;
      } else {
        $('setupTokenValue').textContent = '';
        $('setupCurlValue').textContent = '';
        $('setupTokenResult').hidden = true;
        $('setupNoTokenNote').hidden = false;
      }

      setWizardStep(3);
    } catch {
      setAlert($('setupError'), '网络异常，无法连接管理接口');
    } finally {
      submitBtn.disabled = false;
      backBtn.disabled = false;
      submitBtn.textContent = '完成初始化';
    }
  });

  $('copySetupToken').addEventListener('click', () => {
    copyText($('setupTokenValue').textContent, $('copySetupToken'));
  });
  $('copySetupCurl').addEventListener('click', () => {
    copyText($('setupCurlValue').textContent, $('copySetupCurl'));
  });

  $('enterConsoleBtn').addEventListener('click', () => {
    $('setupTokenValue').textContent = '';
    $('setupCurlValue').textContent = '';
    hideGate();
    updateTopbar();
    notifyAuthenticated();
  });

  // Login tabs
  $('loginTabPassword').addEventListener('click', () => {
    selectLoginTab('password');
    $('loginUsername').focus();
  });
  $('loginTabToken').addEventListener('click', () => {
    selectLoginTab('token');
    $('loginToken').focus();
  });

  // Login via username + password
  $('loginPanelPassword').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const username = $('loginUsername').value.trim();
    const password = $('loginPassword').value;
    if (!username || !password) {
      setAlert($('loginError'), '请输入管理员用户名和密码。');
      return;
    }
    const btn = $('loginPasswordBtn');
    btn.disabled = true;
    btn.textContent = '登录中…';
    setAlert($('loginError'), '');
    try {
      const resp = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await readJsonSafe(resp);
      if (!resp.ok) {
        setAlert(
          $('loginError'),
          resp.status === 401
            ? '用户名或密码错误，请重新输入。'
            : translateApiError(data?.error, '登录失败，请稍后重试。'),
        );
        return;
      }
      $('loginPassword').value = '';
      await fetchStatus();
      hideGate();
      updateTopbar();
      notifyAuthenticated();
    } catch {
      setAlert($('loginError'), '无法连接管理服务，请检查网络或服务状态。');
    } finally {
      btn.disabled = false;
      btn.textContent = '登录';
    }
  });

  // Login via API Token
  $('loginPanelToken').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const token = $('loginToken').value.trim();
    if (!token) {
      setAlert($('loginError'), '请粘贴有效的 API Token。');
      return;
    }
    const btn = $('loginTokenBtn');
    btn.disabled = true;
    btn.textContent = '验证中…';
    setAlert($('loginError'), '');
    try {
      const resp = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token }),
      });
      const data = await readJsonSafe(resp);
      if (!resp.ok) {
        setAlert(
          $('loginError'),
          resp.status === 401
            ? 'API Token 无效或已被吊销，请检查后重试。'
            : translateApiError(data?.error, 'Token 验证失败，请稍后重试。'),
        );
        return;
      }
      $('loginToken').value = '';
      await fetchStatus();
      hideGate();
      updateTopbar();
      notifyAuthenticated();
    } catch {
      setAlert($('loginError'), '无法连接管理服务，请检查网络或服务状态。');
    } finally {
      btn.disabled = false;
      btn.textContent = '使用 Token 登录';
    }
  });

  // Topbar controls
  $('openAuthModal').addEventListener('click', () => openAuthModal('tokens'));
  $('logoutBtn').addEventListener('click', async () => {
    const btn = $('logoutBtn');
    btn.disabled = true;
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'same-origin',
      });
    } catch {
      // Clear local UI state even if network failed
    } finally {
      btn.disabled = false;
    }
    await fetchStatus();
    const modal = $('authModal');
    if (modal?.open) modal.close();
    updateTopbar();
    if (!state.initialized) {
      showSetupGate();
    } else {
      showLoginGate();
    }
    notifyChange();
  });

  // Management modal controls
  const modal = $('authModal');
  $('closeAuthModal').addEventListener('click', () => modal.close());
  modal.addEventListener('click', (ev) => {
    if (ev.target === modal) modal.close();
  });
  modal.addEventListener('close', () => {
    $('createdTokenValue').textContent = '';
    $('createdCurlValue').textContent = '';
    $('createdTokenBanner').hidden = true;
    $('currentPassword').value = '';
    $('newPassword').value = '';
    $('confirmNewPassword').value = '';
  });

  $('modalTabTokens').addEventListener('click', () => selectModalTab('tokens'));
  $('modalTabPerms').addEventListener('click', () => selectModalTab('perms'));
  $('modalTabPassword').addEventListener('click', () => selectModalTab('password'));

  // Create API token
  $('createTokenForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const name = $('newTokenName').value.trim();
    const scope = $('newTokenScope').value;
    if (!name) {
      setAlert($('tokenFeedback'), '请输入 Token 名称。');
      $('newTokenName').focus();
      return;
    }
    const btn = $('createTokenBtn');
    btn.disabled = true;
    btn.textContent = '生成中…';
    setAlert($('tokenFeedback'), '');
    try {
      const resp = await authFetch('/api/auth/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, scope }),
      });
      const data = await readJsonSafe(resp);
      if (!resp.ok) {
        setAlert($('tokenFeedback'), translateApiError(data?.error, '生成 Token 失败'));
        return;
      }
      $('newTokenName').value = '';
      $('createdTokenTitle').textContent = `Token「${data.item?.name || name}」已生成`;
      $('createdTokenValue').textContent = data.token;
      $('createdCurlValue').textContent = makeCurlSnippet(data.token);
      $('createdTokenBanner').hidden = false;
      await loadTokens();
    } catch {
      setAlert($('tokenFeedback'), '请求失败，请检查网络连接');
    } finally {
      btn.disabled = false;
      btn.textContent = '生成 Token';
    }
  });

  $('copyCreatedToken').addEventListener('click', () => {
    copyText($('createdTokenValue').textContent, $('copyCreatedToken'));
  });
  $('copyCreatedCurl').addEventListener('click', () => {
    copyText($('createdCurlValue').textContent, $('copyCreatedCurl'));
  });
  $('dismissCreatedToken').addEventListener('click', () => {
    $('createdTokenValue').textContent = '';
    $('createdCurlValue').textContent = '';
    $('createdTokenBanner').hidden = true;
  });

  // Save permissions
  $('permsForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('savePermsBtn');
    btn.disabled = true;
    btn.textContent = '保存中…';
    setAlert($('permsFeedback'), '');
    const payload = {
      protect_status: $('permProtectStatus').checked,
      protect_plugins: $('permProtectPlugins').checked,
      protect_metrics: $('permProtectMetrics').checked,
    };
    try {
      const resp = await authFetch('/api/auth/permissions', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await readJsonSafe(resp);
      if (!resp.ok) {
        setAlert($('permsFeedback'), translateApiError(data?.error, '保存权限策略失败'));
        return;
      }
      state.permissions = {
        protect_metrics: Boolean(data.protect_metrics),
        protect_plugins: Boolean(data.protect_plugins),
        protect_status: Boolean(data.protect_status),
      };
      setAlert($('permsFeedback'), '统一权限策略已保存并立即生效。', 'success');
      notifyChange();
    } catch {
      setAlert($('permsFeedback'), '保存请求失败，请检查网络连接');
    } finally {
      btn.disabled = false;
      btn.textContent = '保存权限设置';
    }
  });

  // Change password
  $('passwordForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const currentPassword = $('currentPassword').value;
    const newPassword = $('newPassword').value;
    const confirmPassword = $('confirmNewPassword').value;

    if (!currentPassword) {
      setAlert($('passwordFeedback'), '请输入当前管理员密码。');
      $('currentPassword').focus();
      return;
    }
    const newLen = Array.from(newPassword).length;
    if (newLen < 8 || newLen > 128) {
      setAlert($('passwordFeedback'), '新密码长度须为 8–128 位字符。');
      $('newPassword').focus();
      return;
    }
    if (newPassword !== confirmPassword) {
      setAlert($('passwordFeedback'), '两次输入的新密码不一致。');
      $('confirmNewPassword').focus();
      return;
    }

    const btn = $('changePasswordBtn');
    btn.disabled = true;
    btn.textContent = '更新中…';
    setAlert($('passwordFeedback'), '');
    try {
      const resp = await authFetch('/api/auth/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
        _skipAuthIntercept: true,
      });
      const data = await readJsonSafe(resp);
      if (!resp.ok) {
        if (resp.status === 401 && data?.error === 'authentication required') {
          handleUnauthorized(data?.initialized);
          return;
        }
        setAlert($('passwordFeedback'), translateApiError(data?.error, '修改密码失败，请重试'));
        return;
      }
      $('currentPassword').value = '';
      $('newPassword').value = '';
      $('confirmNewPassword').value = '';
      setAlert($('passwordFeedback'), '管理员密码已更新，其他设备会话已自动注销。', 'success');
    } catch {
      setAlert($('passwordFeedback'), '请求失败，请检查网络连接');
    } finally {
      btn.disabled = false;
      btn.textContent = '更新密码';
    }
  });
}

export async function initAuth(options = {}) {
  callbacks.onAuthenticated = options.onAuthenticated || null;
  callbacks.onAuthChange = options.onAuthChange || null;
  bindEvents();

  const enabled = await fetchStatus();
  if (!enabled) {
    hideGate();
    updateTopbar();
    const snap = buildSnapshot();
    notifyChange();
    return snap;
  }

  updateTopbar();
  if (!state.initialized && !state.authenticated) {
    showSetupGate();
  } else if (!state.authenticated) {
    showLoginGate();
  } else {
    hideGate();
  }

  const snap = buildSnapshot();
  notifyChange();
  return snap;
}

window.__mosdnsAuth = {
  authFetch,
  getAuthState,
  openAuthModal,
};
