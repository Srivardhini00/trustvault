(() => {
  const state = {
    user: null,
    owned: [],
    sharedWithMe: [],
    activeTab: 'documents',
    activeShareDoc: null,
    pendingDeepLink: parseDeepLink(window.location.pathname),
  };

  function parseDeepLink(pathname) {
    const docMatch = pathname.match(/^\/documents\/([^/]+)$/);
    if (docMatch) return { type: 'document', id: decodeURIComponent(docMatch[1]) };
    const shareMatch = pathname.match(/^\/share\/([^/]+)$/);
    if (shareMatch) return { type: 'share', token: decodeURIComponent(shareMatch[1]) };
    return null;
  }

  const $ = (id) => document.getElementById(id);

  function showToast(message, kind = 'success') {
    const area = $('toast-area');
    const div = document.createElement('div');
    div.className = `toast ${kind}`;
    div.textContent = message;
    area.appendChild(div);
    setTimeout(() => div.remove(), 4500);
  }

  async function api(url, options = {}) {
    const res = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers: {
        ...(options.body && !(options.body instanceof FormData)
          ? { 'Content-Type': 'application/json' }
          : {}),
        ...(options.headers || {}),
      },
    });
    const contentType = res.headers.get('content-type') || '';
    const payload = contentType.includes('application/json') ? await res.json() : null;
    if (!res.ok) {
      const err = new Error(payload?.error || `Request failed (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return payload;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function setAuthMode(mode) {
    const isLogin = mode === 'login';
    $('tab-login').classList.toggle('active', isLogin);
    $('tab-signup').classList.toggle('active', !isLogin);
    $('login-form').classList.toggle('hidden', !isLogin);
    $('signup-form').classList.toggle('hidden', isLogin);
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tab);
    });
    $('tab-documents-panel').classList.toggle('hidden', tab !== 'documents');
    $('tab-audit-panel').classList.toggle('hidden', tab !== 'audit');
    if (tab === 'audit') {
      loadAuditLog();
    }
  }

  function renderUserState() {
    const authed = Boolean(state.user);
    $('auth-view').classList.toggle('hidden', authed);
    $('workspace-view').classList.toggle('hidden', !authed);
    $('main-nav').classList.toggle('hidden', !authed);
    $('user-controls').classList.toggle('hidden', !authed);

    if (authed) {
      $('user-name').textContent = `${state.user.name} (${state.user.email})`;
      $('user-role').textContent = state.user.role;
      $('user-role').className = `badge ${state.user.role === 'admin' ? 'badge-warn' : ''}`;
    }
  }

  async function loadDocuments() {
    const data = await api('/api/documents');
    state.owned = data.owned;
    state.sharedWithMe = data.sharedWithMe;
    renderDocuments();
    populateAuditDocFilter();
  }

  function populateAuditDocFilter() {
    const select = $('audit-doc-filter');
    const current = select.value;
    select.innerHTML = '<option value="">All My Documents &amp; Auth Events</option>';
    for (const doc of state.owned) {
      const opt = document.createElement('option');
      opt.value = doc.id;
      opt.textContent = `${doc.title} (${doc.originalFilename})`;
      select.appendChild(opt);
    }
    if (current) select.value = current;
  }

  function renderDocuments() {
    const ownedEl = $('owned-list');
    ownedEl.innerHTML = '';
    if (state.owned.length === 0) {
      ownedEl.innerHTML = '<div class="empty-state">No documents uploaded yet.</div>';
    } else {
      for (const doc of state.owned) {
        ownedEl.appendChild(buildOwnedCard(doc));
      }
    }

    const sharedEl = $('shared-list');
    sharedEl.innerHTML = '';
    if (state.sharedWithMe.length === 0) {
      sharedEl.innerHTML = '<div class="empty-state">No documents have been shared with you yet.</div>';
    } else {
      for (const doc of state.sharedWithMe) {
        sharedEl.appendChild(buildSharedCard(doc));
      }
    }
  }

  function buildOwnedCard(doc) {
    const card = document.createElement('div');
    card.className = 'doc-item';

    const top = document.createElement('div');
    top.className = 'doc-top';
    const info = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'doc-title';
    title.textContent = doc.title;
    const meta = document.createElement('div');
    meta.className = 'doc-meta';
    meta.textContent = `${doc.originalFilename} · ${formatBytes(doc.sizeBytes)} · ${doc.mimeType} · ID: ${doc.id}`;
    info.append(title, meta);

    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = `${doc.shareCount} ${doc.shareCount === 1 ? 'share' : 'shares'}`;
    top.append(info, badge);

    const actions = document.createElement('div');
    actions.className = 'doc-actions';

    const viewBtn = mkBtn('View', 'btn btn-secondary btn-sm', () =>
      openViewer({ kind: 'document', id: doc.id, title: doc.title, meta: doc.originalFilename, mimeType: doc.mimeType, canDownload: true })
    );
    const dlBtn = mkBtn('Download', 'btn btn-secondary btn-sm', () => {
      triggerDownload(`/api/documents/${encodeURIComponent(doc.id)}/download`);
    });
    const shareBtn = mkBtn('Share / Revoke', 'btn btn-primary btn-sm', () => openShareModal(doc));
    const auditBtn = mkBtn('Audit Log', 'btn btn-ghost btn-sm', () => {
      switchTab('audit');
      $('audit-doc-filter').value = doc.id;
      loadAuditLog();
    });
    const delBtn = mkBtn('Delete', 'btn btn-danger btn-sm', async () => {
      if (!confirm(`Delete "${doc.title}"? Shares will be removed while audit logs remain intact.`)) return;
      try {
        await api(`/api/documents/${encodeURIComponent(doc.id)}`, { method: 'DELETE' });
        showToast('Document deleted.');
        await loadDocuments();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    actions.append(viewBtn, dlBtn, shareBtn, auditBtn, delBtn);
    card.append(top, actions);
    return card;
  }

  function buildSharedCard(doc) {
    const card = document.createElement('div');
    card.className = 'doc-item';

    const top = document.createElement('div');
    top.className = 'doc-top';
    const info = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'doc-title';
    title.textContent = doc.title;
    const meta = document.createElement('div');
    meta.className = 'doc-meta';
    meta.textContent = `${doc.originalFilename} · ${formatBytes(doc.sizeBytes)} · Owner: ${doc.ownerEmail}`;
    info.append(title, meta);

    const badge = document.createElement('span');
    badge.className = `badge ${doc.permission === 'download' ? 'badge-ok' : 'badge-warn'}`;
    badge.textContent = doc.permission === 'download' ? 'download' : 'view only';
    top.append(info, badge);

    const actions = document.createElement('div');
    actions.className = 'doc-actions';

    const viewBtn = mkBtn('View', 'btn btn-secondary btn-sm', () =>
      openViewer({
        kind: 'document',
        id: doc.id,
        title: doc.title,
        meta: `Shared by ${doc.ownerEmail} (${doc.permission})`,
        mimeType: doc.mimeType,
        canDownload: doc.permission === 'download',
      })
    );
    actions.appendChild(viewBtn);

    if (doc.permission === 'download') {
      const dlBtn = mkBtn('Download', 'btn btn-primary btn-sm', () => {
        triggerDownload(`/api/documents/${encodeURIComponent(doc.id)}/download`);
      });
      actions.appendChild(dlBtn);
    }

    card.append(top, actions);
    return card;
  }

  function mkBtn(label, className, onClick) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = className;
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    return btn;
  }

  function triggerDownload(url) {
    window.open(url, '_blank', 'noopener');
  }

  async function openShareModal(doc) {
    state.activeShareDoc = doc;
    $('share-modal-doc-title').textContent = `${doc.title} (${doc.originalFilename})`;
    $('share-email').value = '';
    $('share-permission').value = 'view';
    $('share-modal').classList.remove('hidden');
    await refreshShareList();
  }

  async function refreshShareList() {
    const doc = state.activeShareDoc;
    if (!doc) return;
    const list = $('share-list');
    list.innerHTML = '<div class="muted">Loading shares...</div>';
    try {
      const { shares } = await api(`/api/documents/${encodeURIComponent(doc.id)}/shares`);
      list.innerHTML = '';
      if (shares.length === 0) {
        list.innerHTML = '<div class="empty-state">Not shared with anyone yet.</div>';
        return;
      }
      for (const s of shares) {
        const row = document.createElement('div');
        row.className = 'share-item';

        const top = document.createElement('div');
        top.className = 'doc-top';
        const who = document.createElement('div');
        const nameEl = document.createElement('div');
        nameEl.className = 'doc-title';
        nameEl.textContent = `${s.userName} (${s.userEmail})`;
        const linkEl = document.createElement('div');
        linkEl.className = 'doc-meta mono';
        const shareUrl = `${window.location.origin}/share/${s.shareToken}`;
        linkEl.textContent = shareUrl;
        who.append(nameEl, linkEl);

        const permBadge = document.createElement('span');
        permBadge.className = `badge ${s.permission === 'download' ? 'badge-ok' : 'badge-warn'}`;
        permBadge.textContent = s.permission;
        top.append(who, permBadge);

        const btns = document.createElement('div');
        btns.className = 'doc-actions';
        btns.appendChild(
          mkBtn('Copy Link', 'btn btn-ghost btn-sm', async () => {
            try {
              await navigator.clipboard.writeText(shareUrl);
              showToast('Share link copied.');
            } catch {
              showToast(shareUrl);
            }
          })
        );
        btns.appendChild(
          mkBtn('Revoke Immediately', 'btn btn-danger btn-sm', async () => {
            try {
              await api(
                `/api/documents/${encodeURIComponent(doc.id)}/shares/${encodeURIComponent(s.userId)}`,
                { method: 'DELETE' }
              );
              showToast(`Revoked access for ${s.userEmail}.`);
              await refreshShareList();
              await loadDocuments();
            } catch (err) {
              showToast(err.message, 'error');
            }
          })
        );

        row.append(top, btns);
        list.appendChild(row);
      }
    } catch (err) {
      list.innerHTML = `<div class="toast error">${err.message}</div>`;
    }
  }

  async function openViewer({ kind, id, token, title, meta, mimeType, canDownload }) {
    $('viewer-title').textContent = title || 'Document Preview';
    $('viewer-meta').textContent = meta || '';

    const viewUrl =
      kind === 'share'
        ? `/api/shares/${encodeURIComponent(token)}/view`
        : `/api/documents/${encodeURIComponent(id)}/view`;
    const downloadUrl =
      kind === 'share'
        ? `/api/shares/${encodeURIComponent(token)}/download`
        : `/api/documents/${encodeURIComponent(id)}/download`;

    const dlBtn = $('viewer-download-btn');
    if (canDownload) {
      dlBtn.classList.remove('hidden');
      dlBtn.onclick = () => triggerDownload(downloadUrl);
    } else {
      dlBtn.classList.add('hidden');
      dlBtn.onclick = null;
    }

    const container = $('viewer-content');
    container.innerHTML = '<div class="muted">Loading document securely from server...</div>';
    $('viewer-modal').classList.remove('hidden');

    try {
      if (mimeType && mimeType.startsWith('image/')) {
        const res = await fetch(viewUrl, { credentials: 'same-origin', cache: 'no-store' });
        if (!res.ok) {
          const errPayload = await res.json().catch(() => ({}));
          throw new Error(errPayload.error || `Access denied (${res.status})`);
        }
        const blob = await res.blob();
        const objUrl = URL.createObjectURL(blob);
        container.innerHTML = '';
        const img = document.createElement('img');
        img.src = objUrl;
        img.alt = title || 'Document image';
        img.onload = () => URL.revokeObjectURL(objUrl);
        container.appendChild(img);
        return;
      }

      if (mimeType === 'application/pdf') {
        container.innerHTML = '';
        const frame = document.createElement('iframe');
        frame.src = viewUrl;
        frame.title = title || 'PDF Preview';
        container.appendChild(frame);
        return;
      }

      const res = await fetch(viewUrl, { credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) {
        const errPayload = await res.json().catch(() => ({}));
        throw new Error(errPayload.error || `Cannot preview (${res.status})`);
      }
      const text = await res.text();
      container.innerHTML = '';
      const pre = document.createElement('pre');
      pre.textContent = text;
      container.appendChild(pre);
    } catch (err) {
      container.innerHTML = `<div class="toast error"></div>`;
      container.firstChild.textContent = err.message;
    }
  }

  async function loadAuditLog() {
    const tbody = $('audit-tbody');
    tbody.innerHTML = '<tr><td colspan="7" class="muted">Loading audit entries...</td></tr>';

    const params = new URLSearchParams();
    const docId = $('audit-doc-filter').value;
    const action = $('audit-action-filter').value;
    if (docId) params.set('documentId', docId);
    if (action) params.set('action', action);

    try {
      const { entries } = await api(`/api/audit?${params.toString()}`);
      tbody.innerHTML = '';
      if (entries.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted">No audit entries match this filter.</td></tr>';
        return;
      }
      for (const entry of entries) {
        const tr = document.createElement('tr');
        const tdSeq = mkCell(String(entry.seq), 'mono');
        const tdTime = mkCell(entry.createdAt, 'mono');
        const tdActor = mkCell(entry.actorEmail);
        const tdAction = document.createElement('td');
        const badge = document.createElement('span');
        badge.className = `badge ${
          entry.action === 'access_denied' || entry.action === 'login_failed' || entry.action === 'revoke'
            ? 'badge-danger'
            : entry.action === 'share' || entry.action === 'upload'
            ? 'badge-ok'
            : ''
        }`;
        badge.textContent = entry.action;
        tdAction.appendChild(badge);

        const tdDoc = mkCell(
          entry.documentTitle ? `${entry.documentTitle} (${entry.documentId.slice(0, 8)}…)` : '—'
        );
        const detailText = entry.targetEmail
          ? `${entry.targetEmail} · ${JSON.stringify(entry.details)}`
          : JSON.stringify(entry.details);
        const tdDetails = mkCell(detailText, 'mono');
        const tdHash = mkCell(`${entry.rowHash.slice(0, 14)}…`, 'mono');

        tr.append(tdSeq, tdTime, tdActor, tdAction, tdDoc, tdDetails, tdHash);
        tbody.appendChild(tr);
      }
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7">${err.message}</td></tr>`;
    }
  }

  function mkCell(text, cls = '') {
    const td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text;
    return td;
  }

  async function verifyAuditChainUi() {
    const badge = $('chain-status-badge');
    badge.textContent = 'Verifying...';
    badge.className = 'badge';
    try {
      const res = await api('/api/audit/verify');
      badge.textContent = `Valid (${res.totalEntries} entries)`;
      badge.className = 'badge badge-ok';
      showToast(`Audit hash chain verified across ${res.totalEntries} entries.`);
    } catch (err) {
      badge.textContent = 'Chain Broken';
      badge.className = 'badge badge-danger';
      showToast(err.message, 'error');
    }
  }

  async function handleDeepLink() {
    const dl = state.pendingDeepLink;
    if (!dl) return;
    const panel = $('deeplink-panel');
    const body = $('deeplink-body');
    panel.classList.remove('hidden');
    body.innerHTML = '<div class="muted">Checking authorization on server...</div>';

    try {
      const endpoint =
        dl.type === 'share'
          ? `/api/shares/${encodeURIComponent(dl.token)}`
          : `/api/documents/${encodeURIComponent(dl.id)}`;
      const { document: doc } = await api(endpoint);

      $('deeplink-title').textContent = doc.title;
      $('deeplink-meta').textContent = `${doc.originalFilename} · Owner: ${doc.ownerEmail || 'You'} · Permission: ${doc.permission}`;

      body.innerHTML = '';
      const row = document.createElement('div');
      row.className = 'doc-actions';

      if (doc.canView) {
        row.appendChild(
          mkBtn('Open Secure Preview', 'btn btn-primary', () =>
            openViewer({
              kind: dl.type,
              id: doc.id,
              token: dl.token,
              title: doc.title,
              meta: `${doc.originalFilename} (${doc.permission})`,
              mimeType: doc.mimeType,
              canDownload: doc.canDownload,
            })
          )
        );
      }
      if (doc.canDownload) {
        const dlUrl =
          dl.type === 'share'
            ? `/api/shares/${encodeURIComponent(dl.token)}/download`
            : `/api/documents/${encodeURIComponent(doc.id)}/download`;
        row.appendChild(mkBtn('Download File', 'btn btn-secondary', () => triggerDownload(dlUrl)));
      }
      body.appendChild(row);
    } catch (err) {
      $('deeplink-title').textContent = 'Access Refused';
      $('deeplink-meta').textContent = 'Server denied access to this link.';
      body.innerHTML = `<div class="toast error"></div>`;
      body.firstChild.textContent = err.message;
    }
  }

  // Event wiring
  $('tab-login').addEventListener('click', () => setAuthMode('login'));
  $('tab-signup').addEventListener('click', () => setAuthMode('signup'));

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('brand-home').addEventListener('click', () => {
    if (state.user) {
      $('deeplink-panel').classList.add('hidden');
      window.history.replaceState({}, '', '/');
      switchTab('documents');
    }
  });

  $('deeplink-close').addEventListener('click', () => {
    $('deeplink-panel').classList.add('hidden');
    state.pendingDeepLink = null;
    window.history.replaceState({}, '', '/');
  });

  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const { user } = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: $('login-email').value,
          password: $('login-password').value,
        }),
      });
      state.user = user;
      renderUserState();
      await loadDocuments();
      await handleDeepLink();
      showToast(`Signed in as ${user.email}`);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('signup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const { user } = await api('/api/auth/signup', {
        method: 'POST',
        body: JSON.stringify({
          name: $('signup-name').value,
          email: $('signup-email').value,
          password: $('signup-password').value,
        }),
      });
      state.user = user;
      renderUserState();
      await loadDocuments();
      await handleDeepLink();
      showToast('Account created and signed in.');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('logout-btn').addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    state.user = null;
    state.owned = [];
    state.sharedWithMe = [];
    renderUserState();
    showToast('Logged out.');
  });

  $('upload-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fileInput = $('upload-file');
    if (!fileInput.files || fileInput.files.length === 0) return;

    const formData = new FormData();
    formData.append('title', $('upload-title').value);
    formData.append('file', fileInput.files[0]);

    try {
      await api('/api/documents', { method: 'POST', body: formData });
      $('upload-title').value = '';
      fileInput.value = '';
      showToast('Document uploaded securely (private by default).');
      await loadDocuments();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('share-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!state.activeShareDoc) return;
    try {
      await api(`/api/documents/${encodeURIComponent(state.activeShareDoc.id)}/shares`, {
        method: 'POST',
        body: JSON.stringify({
          email: $('share-email').value,
          permission: $('share-permission').value,
        }),
      });
      $('share-email').value = '';
      showToast('Share updated.');
      await refreshShareList();
      await loadDocuments();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  $('refresh-docs-btn').addEventListener('click', () => loadDocuments().catch((e) => showToast(e.message, 'error')));
  $('refresh-audit-btn').addEventListener('click', () => loadAuditLog());
  $('audit-doc-filter').addEventListener('change', () => loadAuditLog());
  $('audit-action-filter').addEventListener('change', () => loadAuditLog());
  $('verify-chain-btn').addEventListener('click', () => verifyAuditChainUi());
  $('close-share-modal').addEventListener('click', () => $('share-modal').classList.add('hidden'));
  $('close-viewer-modal').addEventListener('click', () => {
    $('viewer-modal').classList.add('hidden');
    $('viewer-content').innerHTML = '';
  });

  // Bootstrap session on load
  (async () => {
    try {
      const { user } = await api('/api/auth/me');
      state.user = user;
      renderUserState();
      await loadDocuments();
      await handleDeepLink();
    } catch {
      renderUserState();
    }
  })();
})();
