(() => {
  'use strict';

  const maxAccounts = 500;
  const maxTaskConcurrency = 20;
  const defaultTaskConcurrency = 3;
  const concurrencyPreference = 'chatgpt2fa.relay.taskConcurrency';
  const startable = new Set(['idle', 'failed', 'canceled', 'review']);
  const validConcurrency = (value) => Number.isInteger(value) && value >= 1 && value <= maxTaskConcurrency;
  const rowStatus = {
    idle: ['待授权', 'neutral'],
    starting: ['正在准备授权', 'running'],
    pending: ['等待本人授权', 'history'],
    finishing: ['正在提交', 'running'],
    success: ['成功', 'success'],
    unknown: ['结果待核对', 'history'],
    failed: ['失败', 'error'],
    exists: ['账号已存在', 'history'],
    review: ['工作空间待核对', 'history'],
    canceled: ['已取消', 'neutral'],
  };
  const emailPattern = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/u;
  const isEmail = (email) => typeof email === 'string' && email.length <= 320 && emailPattern.test(email);
  const hasId = (id) => Number.isSafeInteger(id) && id > 0;
  const identifier = (value) => typeof value === 'string' && value.length > 0;
  const safeMessage = (error, fallback) => Number.isInteger(error?.status) && error.message ? error.message : fallback;

  function parseEmails(text) {
    const emails = new Map();
    let ignored = 0;
    for (const line of text.split(/\r\n|\n|\r/)) {
      if (!line.trim()) continue;
      const text = line.trim();
      const first = text.indexOf('----');
      const last = text.lastIndexOf('----');
      const email = (first < 0 ? text : text.slice(0, first)).trim();
      let login;
      if (first >= 0) {
        const password = text.slice(first + 4, last);
        const secret = text.slice(last + 4).replace(/\s/g, '').toUpperCase().replace(/=+$/, '');
        if (first === last || !password || password.length > 4096 || !/^[A-Z2-7]{16,128}$/.test(secret)) {
          ignored += 1;
          continue;
        }
        login = {password, secret};
      }
      if (isEmail(email)) {
        const key = email.toLowerCase();
        if (login || !emails.has(key)) emails.set(key, {email, login});
      } else ignored += 1;
    }
    return {emails, ignored};
  }

  function openAIUrl(value) {
    if (typeof value !== 'string' || value.includes('#')) return '';
    try {
      const url = new URL(value);
      if (url.origin === 'https://auth.openai.com' && url.pathname === '/oauth/authorize' && !url.username && !url.password) return url.href;
    } catch {
      // An invalid response does not produce a clickable authorization link.
    }
    return '';
  }

  window.createRelayView = ({request, reconnect}) => {
    const ids = {
      capability: 'relayCapability', controls: 'relayControls',
      connectionForm: 'relayConnectionForm', baseUrl: 'relayBaseUrl', adminKey: 'relayAdminKey',
      savedSiteFields: 'relaySavedSiteFields', savedSite: 'relaySavedSite', savedSitesHint: 'relaySavedSitesHint',
      rememberSiteOption: 'relayRememberSiteOption', rememberSite: 'relayRememberSite',
      deleteSite: 'relayDeleteSite', reloadSites: 'relayReloadSites',
      connect: 'relayConnect', disconnect: 'relayDisconnect', connectionBadge: 'relayConnectionBadge',
      connectionMessage: 'relayConnectionMessage', settingsFields: 'relaySettingsFields', settingsNotice: 'relaySettingsNotice',
      nativeLink: 'relayNativeLink', syncModels: 'relaySyncModels', modelNotice: 'relayModelNotice',
      importForm: 'relayImportForm', importStart: 'relayImportStart', emails: 'relayEmails', count: 'relayCount',
      importOnly: 'relayImportOnly',
      savedAccounts: 'relaySavedAccounts', savedAccountCount: 'relaySavedAccountCount',
      savedAccountNotice: 'relaySavedAccountNotice', savedAccountRows: 'relaySavedAccountRows',
      savedAccountRefresh: 'relaySavedAccountRefresh', savedAccountTable: 'relaySavedAccountTable',
      savedAccountSearch: 'relaySavedAccountSearch', savedAccountSearchEmpty: 'relaySavedAccountSearchEmpty',
      savedDetailDialog: 'relaySavedAccountDialog', savedDetailNotice: 'relaySavedDetailNotice',
      savedDetailClose: 'relaySavedDetailClose', savedDetailRetry: 'relaySavedDetailRetry',
      savedDetailFields: 'relaySavedDetailFields', savedDetailEmail: 'relaySavedDetailEmail',
      savedDetailPassword: 'relaySavedDetailPassword', savedDetailSecret: 'relaySavedDetailSecret',
      savedDetailLineWrap: 'relaySavedDetailLineWrap', savedDetailLine: 'relaySavedDetailLine',
      savedCopyEmail: 'relaySavedCopyEmail', savedCopyPassword: 'relaySavedCopyPassword',
      savedCopySecret: 'relaySavedCopySecret', savedCopyLine: 'relaySavedCopyLine',
      taskConcurrency: 'relayTaskConcurrency', taskConcurrencyHint: 'relayTaskConcurrencyHint',
      queueMessage: 'relayQueueMessage', batchStatus: 'relayBatchStatus', stopBatch: 'relayStopBatch',
      table: 'relayTable', rows: 'relayRows', active: 'relayActive',
      activeTitle: 'relayActiveTitle', activeEmail: 'relayActiveEmail', activeSettings: 'relayActiveSettings',
      activeWorkspace: 'relayActiveWorkspace', popupStatus: 'relayPopupStatus',
      authLink: 'relayAuthLink', check: 'relayCheck', manual: 'relayManual', callbackMode: 'relayCallbackMode',
      finishForm: 'relayFinishForm', callbackUrl: 'relayCallbackUrl',
      finish: 'relayFinish', cancel: 'relayCancel', flowMessage: 'relayFlowMessage',
    };
    const ui = Object.fromEntries(Object.entries(ids).map(([key, id]) => [key, document.getElementById(id)]));
    const savedDetailFields = [
      {key: 'email', field: ui.savedDetailEmail, button: ui.savedCopyEmail, label: '邮箱'},
      {key: 'password', field: ui.savedDetailPassword, button: ui.savedCopyPassword, label: '密码'},
      {key: 'secret', field: ui.savedDetailSecret, button: ui.savedCopySecret, label: '2FA 密钥'},
    ];
    const accounts = new Map();
    const inflight = new Set();
    let supported = null;
    let settingsSupported = false;
    let loginSupported = false;
    let sitesSupported = false;
    let reauthSupported = null;
    let watchSupported = null;
    let reauthConcurrencySupported = false;
    let watchConcurrencySupported = false;
    let importSupported = null;
    let savedAccountResultSupported = false;
    let taskConcurrencySupported = false;
    let savedSites = new Map();
    let selectedSiteId = '';
    let sitesStatus = 'idle';
    let sitesRevision = 0;
    const settingsView = window.createRelaySettings?.({syncCatalog});
    let online = false;
    let connection = null;
    let selected = null;
    let batch = null;
    let pageSuspended = false;
    let pageRevision = 0;
    let queueRevision = 0;
    let savingQueue = false;
    let pendingQueueTab = null;
    let savedRecords = {records: [], loading: false, loaded: false, error: ''};
    let savedDetail = null;
    let busy = '';
    let visible = false;
    let autoTimer;
    let renderFrame;
    const reauthView = window.createRelayReauthView?.({request, onChange: render, sessionExpired: localSessionExpired,
      getDetectionSettings: () => watchView.detectionSettings(), onImported: (data) => watchView?.imported(data),
      onRecords: renderSavedRecords});
    const watchView = window.createRelayWatchView?.({request, sessionExpired: localSessionExpired,
      onBatchChange: () => reauthView?.refresh()});

    const canRequest = () => supported === true && online && !busy && !pageSuspended;
    const canSubmitQueue = () => canRequest() && !savingQueue;
    const canStart = () => canSubmitQueue() && settingsSupported && connection && !reauthView?.hasWork();
    const canStartManually = () => canStart() && !batch && inflight.size === 0;
    const call = (route, body, timeout) => request(`/api/relay/${route}`, {method: 'POST', body, timeout});
    const setText = (node, value) => { if (node.textContent !== value) node.textContent = value; };
    const connectionMessage = (message) => setText(ui.connectionMessage, message);
    const queueMessage = (message) => setText(ui.queueMessage, message);
    const savedDetailUpgradeMessage = '本机工具需要重新启动，才能查看完整资料。';

    function prepareBatchPush({resume = false} = {}) {
      if (!connection) throw new Error('请先在「中转站上号」连接目标站点并完成入站设置。');
      if (!canStartManually()) throw new Error('中转站上号正在处理任务，请稍后再开始。');
      if (resume) return {connection_id: connection.id};
      let issue = '';
      const prepared = settingsView.read(message => { issue = message; });
      if (!prepared) throw new Error('请在「中转站上号」检查入站设置。' + issue);
      return {connection_id: connection.id, settings: prepared.settings};
    }

    function clearSavedDetail() {
      if (!savedDetail) return;
      savedDetail.line = '';
      savedDetail = null;
      for (const {field} of savedDetailFields) field.value = '';
      ui.savedDetailLine.value = '';
      ui.savedDetailLineWrap.hidden = true;
      ui.savedDetailFields.hidden = true;
      ui.savedDetailRetry.hidden = true;
      setText(ui.savedDetailNotice, '');
    }

    function closeSavedDetail() {
      clearSavedDetail();
      if (ui.savedDetailDialog?.open) ui.savedDetailDialog.close();
    }

    const currentSavedDetail = (detail) => detail === savedDetail && ui.savedDetailDialog.open;

    async function readSavedDetail(detail) {
      ui.savedDetailRetry.hidden = true;
      if (!savedAccountResultSupported) {
        setText(ui.savedDetailNotice, savedDetailUpgradeMessage);
        return;
      }
      setText(ui.savedDetailNotice, '正在读取资料…');
      try {
        const data = await request(`/api/relay/accounts/${encodeURIComponent(detail.id)}/result`);
        if (!currentSavedDetail(detail)) return;
        if (!identifier(data?.line) || savedDetailFields.some(({key}) => !identifier(data[key])) ||
            data.email.toLowerCase() !== detail.email.toLowerCase()) {
          throw new Error('Invalid saved account result');
        }
        for (const {key, field} of savedDetailFields) field.value = data[key];
        detail.line = data.line;
        ui.savedDetailFields.hidden = false;
        setText(ui.savedDetailNotice, '');
      } catch (error) {
        if (!currentSavedDetail(detail) || localSessionExpired(error)) return;
        const message = error?.status === 404 ? savedDetailUpgradeMessage
          : error?.status === 409 ? '这条资料已更新，请刷新列表后重新选择。'
          : '暂时无法读取这条资料，请重试。';
        setText(ui.savedDetailNotice, message);
        ui.savedDetailRetry.hidden = error?.status === 404 || error?.status === 409;
      }
    }

    function openSavedDetail({id, email}) {
      if (!ui.savedDetailDialog || !online || !visible || pageSuspended || !identifier(id) || !identifier(email)) return;
      clearSavedDetail();
      const detail = {id, email, line: '', copyRevision: 0};
      savedDetail = detail;
      if (!ui.savedDetailDialog.open) ui.savedDetailDialog.showModal();
      void readSavedDetail(detail);
    }

    async function copySavedDetail(field, label, value = field.value) {
      const detail = savedDetail;
      if (!detail?.line || !value || !currentSavedDetail(detail)) return;
      const copyRevision = ++detail.copyRevision;
      const currentCopy = () => currentSavedDetail(detail) && detail.copyRevision === copyRevision;
      try {
        if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
        await navigator.clipboard.writeText(value);
        if (currentCopy()) setText(ui.savedDetailNotice, `已复制${label}。`);
      } catch {
        if (!currentCopy()) return;
        if (field === ui.savedDetailLine) {
          field.value = value;
          ui.savedDetailLineWrap.hidden = false;
        }
        field.focus();
        field.select();
        setText(ui.savedDetailNotice, `请按 Ctrl+C 复制已选中的${label}。`);
      }
    }

    ui.savedDetailClose?.addEventListener('click', closeSavedDetail);
    ui.savedDetailDialog?.addEventListener('cancel', (event) => {
      event.preventDefault();
      closeSavedDetail();
    });
    ui.savedDetailDialog?.addEventListener('close', () => {
      if (!ui.savedDetailDialog.open) clearSavedDetail();
    });
    ui.savedDetailRetry?.addEventListener('click', () => {
      if (savedDetail && !ui.savedDetailRetry.hidden) void readSavedDetail(savedDetail);
    });
    for (const {field, button, label} of savedDetailFields) {
      button?.addEventListener('click', () => void copySavedDetail(field, label));
    }
    ui.savedCopyLine?.addEventListener('click', () => {
      if (savedDetail?.line) void copySavedDetail(ui.savedDetailLine, '完整资料', savedDetail.line);
    });

    function renderSavedRecords(state) {
      savedRecords = state;
      if (!ui.savedAccounts) return;
      renderSavedRecordRows();
      renderSavedRecordsNotice();
    }

    function renderSavedRecordRows() {
      const {records, loaded} = savedRecords;
      const query = ui.savedAccountSearch?.value.trim().toLowerCase();
      const matches = query ? records.filter(item => item.email.toLowerCase().includes(query)) : records;
      const count = query ? `${matches.length} / ${records.length} 个` : `${records.length} 个`;
      setText(ui.savedAccountCount, loaded ? count : '');
      ui.savedAccountRows.replaceChildren(...matches.map(item => {
        const row = document.createElement('tr');
        row.insertCell().textContent = item.email;
        row.insertCell().textContent = item.source === 'manual_import' ? '直接导入' : '更换记录';
        row.insertCell().textContent = Number(item.finished_at) > 0
          ? new Date(item.finished_at * 1000).toLocaleString('zh-CN') : '—';
        row.insertCell().append(action('查看资料', () => openSavedDetail(item), !identifier(item.id)));
        return row;
      }));
      ui.savedAccountTable.hidden = matches.length === 0;
      if (ui.savedAccountSearchEmpty) ui.savedAccountSearchEmpty.hidden = !(loaded && query && records.length && !matches.length);
    }

    function renderSavedRecordsNotice() {
      if (!ui.savedAccounts) return;
      const {records, loading, loaded, error} = savedRecords;
      ui.savedAccountRefresh.disabled = !importSupported || !online || pageSuspended || loading;
      setText(ui.savedAccountNotice, !importSupported ? '重新启动本机工具即可读取账号资料。'
        : !online ? '等待本机后台连接。'
        : loading ? '正在读取本机资料…'
        : error || (loaded && records.length === 0 ? '暂无已保存的账号资料。' : ''));
    }

    ui.savedAccountRefresh?.addEventListener('click', () => void reauthView?.refreshRecords());
    ui.savedAccountSearch?.addEventListener('input', renderSavedRecordRows);

    if (ui.taskConcurrency) {
      let savedConcurrency;
      try { savedConcurrency = Number(localStorage.getItem(concurrencyPreference)); } catch {}
      ui.taskConcurrency.value = validConcurrency(savedConcurrency) ? savedConcurrency : defaultTaskConcurrency;
      ui.taskConcurrency.addEventListener('change', () => {
        const value = ui.taskConcurrency.valueAsNumber;
        if (!validConcurrency(value)) return;
        try { localStorage.setItem(concurrencyPreference, String(value)); } catch {}
      });
    }

    function action(label, onClick, disabled = false) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'text-button table-action';
      button.textContent = label;
      button.disabled = disabled;
      button.addEventListener('click', onClick);
      return button;
    }

    function renderRows() {
      const rows = document.createDocumentFragment();
      for (const account of accounts.values()) {
        const tr = document.createElement('tr');
        const email = tr.insertCell();
        const emailLabel = document.createElement('strong');
        emailLabel.className = 'record-email';
        emailLabel.textContent = account.email;
        email.append(emailLabel);

        const status = tr.insertCell();
        const badge = document.createElement('span');
        let [label, color] = rowStatus[account.status];
        if (account.status === 'pending' && account.callbackBusy) {
          [label, color] = rowStatus.finishing;
        } else if (account.status === 'pending' && account.automaticLogin) {
          [label, color] = account.loginStage === 'waiting_user' ? ['等待补充操作', 'history'] : ['自动登录中', 'running'];
        } else if (account.status === 'idle' && batch?.pending.includes(account)) {
          label = '已排队';
        }
        badge.className = `badge ${color}`;
        badge.textContent = label;
        status.append(badge);
        if (account.detail) {
          const detail = document.createElement('p');
          detail.className = 'record-detail relay-row-detail';
          detail.textContent = account.detail;
          status.append(detail);
        }
        if (hasId(account.accountId) && ['exists', 'review', 'unknown'].includes(account.status)) {
          const accountReference = document.createElement('p');
          accountReference.className = 'record-detail relay-row-detail';
          accountReference.textContent = `中转站账号 ID ${account.accountId}。可到站内按 ID 查看。`;
          status.append(accountReference);
        }

        const operation = tr.insertCell();
        if (account.status === 'unknown' && account.flowId && account.connectionId === connection?.id) {
          operation.append(action('查询本次结果', () => checkResult(account), !canRequest() || account.checking));
        } else if (account.status === 'review') {
          operation.append(action('重新核对', () => start(account), !canStartManually()));
        } else if (account.status === 'pending' || account.status === 'finishing') {
          operation.append(action('查看授权步骤', () => {
            selectAccount(account);
            render();
            ui.activeTitle.focus();
          }));
        } else if (['idle', 'failed', 'canceled'].includes(account.status)) {
          operation.append(action('开始授权并入站', () => start(account), !canStartManually()));
        }
        rows.append(tr);
      }
      ui.rows.replaceChildren(rows);
      ui.table.hidden = accounts.size === 0;
      setText(ui.count, `${accounts.size} 个账号`);
    }

    function render() {
      if (renderFrame !== undefined) {
        cancelAnimationFrame(renderFrame);
        renderFrame = undefined;
      }
      const canSend = canRequest();
      const connected = Boolean(connection);
      ui.capability.hidden = supported === true;
      setText(ui.capability, supported === false
        ? '本机后台仍在运行旧版。请先保存手头工作，按 Ctrl+Alt+Delete 选择「注销」并重新登录，或正常重启电脑后登录。'
          + '登录后重新打开本机工具。若未设置登录自启，请双击「启动2FA工具.cmd」。'
        : '正在检查本机服务是否支持上号。');
      ui.controls.hidden = supported !== true;
      ui.controls.disabled = supported !== true || !online;
      const savedSite = savedSites.get(selectedSiteId);
      const editingConnection = canSend && !connected && settingsSupported && sitesStatus !== 'loading';
      ui.savedSiteFields.hidden = !sitesSupported;
      ui.savedSite.disabled = !editingConnection;
      ui.rememberSiteOption.hidden = !sitesSupported;
      ui.rememberSite.disabled = !editingConnection;
      ui.baseUrl.disabled = !editingConnection;
      ui.baseUrl.readOnly = Boolean(savedSite);
      ui.adminKey.disabled = !editingConnection;
      ui.adminKey.required = !savedSite;
      ui.adminKey.placeholder = savedSite ? '已保存，可输入新 Key' : '';
      ui.deleteSite.hidden = !savedSite || connected;
      ui.deleteSite.disabled = !editingConnection;
      ui.reloadSites.hidden = !sitesSupported || sitesStatus !== 'error' || connected;
      ui.reloadSites.disabled = !editingConnection;
      setText(ui.savedSitesHint, !settingsSupported ? '' : !sitesSupported
        ? '重新启动本机工具后可保存站点，本次仍可临时连接。'
        : sitesStatus === 'loading' ? '正在读取已保存的中转站。'
          : sitesStatus === 'error' ? '未能读取已保存的中转站，可重试或填写站点信息。'
            : savedSite ? '留空使用已保存的 Key。填写新 Key 并勾选记住，连接成功后会更新。'
              : '勾选记住即可在本机加密保存 Key，下次选择站点即可连接。');
      ui.connect.hidden = connected;
      ui.connect.disabled = !editingConnection;
      setText(ui.connect, busy === 'connect' ? '正在连接并读取目录…' : '连接中转站');
      ui.disconnect.hidden = !connected;
      ui.disconnect.disabled = !canSend || !connected || reauthView?.hasWork();
      setText(ui.disconnect, busy === 'disconnect' ? '正在断开…' : '断开中转站');
      ui.connectionBadge.className = `badge ${connected ? 'success' : 'neutral'}`;
      setText(ui.connectionBadge, connected ? '已连接' : '未连接');
      settingsView?.setEnabled(Boolean(canStartManually()));
      ui.importStart.disabled = !canStartManually();
      if (ui.importOnly) ui.importOnly.disabled = !canSubmitQueue();
      if (ui.taskConcurrency) ui.taskConcurrency.disabled = !taskConcurrencySupported || !canStartManually();
      if (ui.taskConcurrencyHint) setText(ui.taskConcurrencyHint, taskConcurrencySupported
        ? '同时接入的账号数。仅填邮箱的账号会逐个打开授权页。'
        : '重新启动本机工具即可选择任务并发数。当前逐个接入。');
      ui.stopBatch.hidden = !batch?.pending.length;
      if (batch) {
        const pending = batch.pending.length;
        const running = inflight.size;
        const processed = batch.rows.length - pending - running;
        const waiting = [...inflight].filter(account => account.loginStage === 'waiting_user' && !account.callbackBusy).length;
        const waitingHint = waiting ? `（${waiting} 个等待补充操作）` : '';
        const busyHint = batch.retryTimer === undefined ? '' : '。正在等待后台空位';
        setText(ui.batchStatus, `已处理 ${processed} / ${batch.rows.length} · 运行中 ${running}${waitingHint} · 排队 ${pending}${busyHint}`);
      }
      ui.settingsFields.hidden = !settingsSupported;
      const notice = !settingsSupported
        ? '请重新启动本机后台，再刷新页面。也可以先填写站点地址，打开中转站的账号管理页。'
        : !connected
          ? '连接中转站后可设置账号。'
          : batch
            ? '本次加入的账号使用同一套设置。'
            : inflight.size
              ? '本次任务的设置已保存。授权结束后可继续编辑。'
            : '';
      setText(ui.settingsNotice, notice);
      updateNativeLink();
      setText(ui.syncModels, busy === 'catalog' ? '正在同步…' : '从站点同步模型目录');

      ui.active.hidden = !selected;
      if (selected) {
        setText(ui.activeEmail, selected.email);
        setText(ui.activeSettings, selected.settingsSummary);
        const {expected_workspace_id: workspaceId, workspace_policy: workspacePolicy} = selected.settings;
        const target = workspacePolicy === 'business' ? '目标 Business / Team 工作空间' : '目标工作空间';
        const workspaceHint = workspaceId
          ? `目标工作空间 ID ${workspaceId}。入站前会核对实际授权的 ID。`
          : selected.automaticLogin ? '自动排除个人账户，选择唯一的其他工作空间并继续。若有多个团队且未指定目标，浏览器会等待选择。'
            : `未指定工作空间 ID。如果 OpenAI 显示多个工作空间，请选择${target}。`;
        ui.activeWorkspace.hidden = false;
        setText(ui.activeWorkspace, workspaceHint);
        setText(ui.popupStatus, selected.popupMessage);
        setText(ui.callbackMode, selected.callbackMessage);
        setText(ui.flowMessage, selected.flowMessage || '');
        setText(ui.authLink, selected.authOpened ? '重新打开 OpenAI 授权页' : '打开 OpenAI 授权页');
      }
      const canComplete = selected?.status === 'pending' && canSend && !selected.canceling &&
        !selected.callbackBusy && !selected.cancelUnconfirmed;
      if (canComplete && !selected.automaticLogin) ui.authLink.href = selected.authUrl;
      else ui.authLink.removeAttribute('href');
      ui.authLink.setAttribute('aria-disabled', String(!canComplete));
      ui.authLink.hidden = Boolean(selected?.automaticLogin);
      ui.manual.hidden = Boolean(selected?.automaticLogin);
      ui.callbackUrl.disabled = !canComplete;
      ui.finish.disabled = !canComplete;
      ui.cancel.disabled = !canComplete;
      ui.check.hidden = !(selected?.autoCallback || selected?.cancelUnconfirmed);
      ui.check.disabled = !canSend || selected?.checking || selected?.canceling || selected?.status !== 'pending';
      setText(ui.finish, selected?.status === 'finishing' ? '正在提交…' : '提交回调地址并添加账号');
      setText(ui.cancel, selected?.canceling ? '正在取消…' : '取消本次授权');
      renderRows();
      renderSavedRecordsNotice();
      reauthView?.update({supported: reauthSupported, online, visible, connection: connection?.id || null,
                          canSend: canSend && !savingQueue && inflight.size === 0 && !batch, importSupported,
                          concurrencySupported: reauthConcurrencySupported});
      watchView?.update({supported: watchSupported, online, visible: visible && !pageSuspended, savedSites, sitesStatus,
                         concurrencySupported: watchConcurrencySupported});
      scheduleAutoCheck();
    }

    function updateQueue() {
      advanceBatch();
      scheduleAutoCheck();
      if (renderFrame === undefined) renderFrame = requestAnimationFrame(render);
    }

    function updateNativeLink() {
      let href = '';
      try {
        const base = new URL(ui.baseUrl.value.trim());
        if (base.protocol === 'https:' && !base.username && !base.password && !base.search && !base.hash &&
            ['', '/', '/api/v1', '/api/v1/', '/api/v1/admin', '/api/v1/admin/'].includes(base.pathname)) {
          href = new URL('/admin/accounts', base.origin).href;
        }
      } catch {
        // The user is still filling in the HTTPS address.
      }
      if (href) ui.nativeLink.href = href;
      else ui.nativeLink.removeAttribute('href');
      ui.nativeLink.hidden = !href;
    }

    ui.baseUrl.addEventListener('input', updateNativeLink);
    ui.baseUrl.addEventListener('change', updateNativeLink);

    function selectSavedSite(id) {
      const site = savedSites.get(id);
      if (site || selectedSiteId) ui.baseUrl.value = site?.base_url ?? '';
      selectedSiteId = site?.id ?? '';
      ui.savedSite.value = selectedSiteId;
      ui.adminKey.value = '';
      ui.rememberSite.checked = true;
      updateNativeLink();
    }

    function applySavedSites(data, preferredId) {
      if (!Array.isArray(data?.sites)) throw new Error('Invalid saved relay list');
      savedSites = new Map(data.sites.filter(site => identifier(site?.id) && identifier(site?.base_url))
        .map(({id, base_url}) => [id, {id, base_url}]));
      ui.savedSite.replaceChildren(new Option('新建连接', ''), ...[...savedSites.values()]
        .map(site => new Option(site.base_url, site.id)));
      const nextId = savedSites.has(preferredId) ? preferredId : '';
      if (nextId !== selectedSiteId || nextId) selectSavedSite(nextId);
      sitesStatus = 'ready';
    }

    function resetSavedSites() {
      sitesRevision += 1;
      sitesStatus = 'idle';
      savedSites.clear();
      selectSavedSite('');
      ui.savedSite.replaceChildren(new Option('新建连接', ''));
    }

    async function loadSavedSites(preferredId = null) {
      if (!sitesSupported || !online || pageSuspended || sitesStatus === 'loading') return;
      const revision = ++sitesRevision;
      sitesStatus = 'loading';
      render();
      try {
        const data = await request('/api/relay/sites');
        if (revision === sitesRevision) applySavedSites(data, preferredId ?? data?.last_site_id);
      } catch (error) {
        if (revision === sitesRevision) {
          sitesStatus = 'error';
          localSessionExpired(error);
        }
      } finally {
        if (revision === sitesRevision) render();
      }
    }

    function loadSitesForView() {
      if (visible && sitesStatus === 'idle' && !busy) void loadSavedSites(selectedSiteId || null);
    }

    ui.savedSite.addEventListener('change', () => {
      if (!canRequest() || connection) return;
      selectSavedSite(ui.savedSite.value);
      connectionMessage('');
      render();
    });
    ui.reloadSites.addEventListener('click', () => {
      if (canRequest() && !connection) void loadSavedSites(selectedSiteId || (ui.baseUrl.value ? '' : null));
    });

    async function syncCatalog() {
      if (!canStartManually()) return;
      const requestConnection = connection;
      busy = 'catalog';
      setText(ui.modelNotice, '正在从中转站读取目录。');
      render();
      try {
        const data = await call('catalog', {connection_id: requestConnection.id}, 30000);
        if (requestConnection !== connection) return;
        if (!settingsView.setCatalog(data)) setText(ui.modelNotice, '目录数据不完整，已保留当前设置。请稍后重试。');
      } catch (error) {
        if (!connectionExpired(error) && !localSessionExpired(error)) {
          setText(ui.modelNotice, safeMessage(error, '目录同步失败，已保留当前设置。'));
        }
      } finally {
        busy = '';
        render();
      }
    }

    function selectAccount(account) {
      if (selected === account) return;
      selected = account;
      ui.callbackUrl.value = '';
      ui.manual.open = Boolean(account && !account.autoCallback);
    }

    function retireFlow(account) {
      inflight.delete(account);
      account.authUrl = '';
      if (selected === account) {
        selectAccount([...inflight].find(item => item.status === 'pending' || item.status === 'finishing') ?? null);
      }
    }

    const mayHaveAutoSubmitted = (account) => account.autoCallback && account.authOpened;

    function recordUnknown(account, message, accountId) {
      account.status = 'unknown';
      account.detail = message;
      if (hasId(accountId)) account.accountId = accountId;
    }

    function applyExistingAccount(account, outcome, message, accountId) {
      if (outcome !== 'already_exists' && outcome !== 'workspace_review') return false;
      const unrestricted = account.settings?.workspace_policy === 'any' && account.settings?.expected_workspace_id === '';
      const duplicate = outcome === 'already_exists' && (hasId(accountId) || unrestricted);
      account.status = duplicate ? 'exists' : 'review';
      account.accountId = hasId(accountId) ? accountId : undefined;
      if (duplicate) {
        account.detail = '已确认站内已有该账号，本次已跳过添加。';
      } else {
        const reason = outcome === 'workspace_review' && typeof message === 'string' && message
          ? message : '请在中转站核对同邮箱账号的工作空间。';
        account.detail = `${reason} 修正后点「重新核对」，可再查一次站内记录。`;
      }
      return true;
    }

    function clearConnection(message) {
      invalidateQueueSubmission();
      stopBatch('中转站连接已结束。后续授权已停止。');
      const previousId = connection?.id;
      for (const account of inflight) {
        const mayHaveWritten = account.callbackBusy || mayHaveAutoSubmitted(account) ||
          account.status === 'finishing' || (account.status === 'starting' && account.requiresLogin);
        if (mayHaveWritten) {
          recordUnknown(account, '旧连接已结束。请到中转站的账号列表核对结果，避免重复添加。');
        } else if (account.status !== 'canceled') {
          account.status = 'failed';
          account.detail = '中转站连接已结束。重新连接后可开始新的授权。';
        }
        account.authUrl = '';
      }
      inflight.clear();
      selectAccount(null);
      connection = null;
      for (const account of accounts.values()) {
        delete account.login;
        if (account.requiresLogin && account.status === 'idle') account.detail = '登录信息已清除，请重新粘贴此账号。';
      }
      ui.adminKey.value = '';
      settingsView?.clear();
      connectionMessage(message);
      for (const account of accounts.values()) {
        if (account.status === 'unknown' && account.connectionId === previousId) {
          account.detail = '旧连接已结束。请到中转站的账号列表核对结果，避免重复添加。';
        }
      }
    }

    function resetSession() {
      online = false;
      closeSavedDetail();
      if (ui.savedAccountSearch) ui.savedAccountSearch.value = '';
      reauthView?.resetSession();
      watchView?.resetSession();
      resetSavedSites();
      clearConnection('本机页面会话已更新，请重新连接中转站。');
      render();
    }

    function localSessionExpired(error) {
      if (error?.outcome || error?.status !== 401 || !error.message?.startsWith('页面会话已失效')) return false;
      resetSession();
      reconnect();
      return true;
    }

    function connectionExpired(error) {
      if (error?.outcome !== 'connection_expired') return false;
      clearConnection(safeMessage(error, '中转站连接已过期，请重新连接。'));
      return true;
    }

    function recordExpiredFlow(account, error) {
      if (account.callbackBusy || mayHaveAutoSubmitted(account)) {
        account.status = 'unknown';
        account.detail = '本机授权记录已过期，请到中转站核对账号列表。';
        account.flowId = '';
      } else {
        account.status = 'failed';
        account.detail = safeMessage(error, '本次授权已过期，请重新开始。');
      }
      retireFlow(account);
    }

    ui.connectionForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (!canRequest() || !settingsSupported || connection || sitesStatus === 'loading') return;
      const site = savedSites.get(selectedSiteId);
      const baseUrl = site?.base_url ?? ui.baseUrl.value.trim();
      const adminKey = ui.adminKey.value.trim();
      ui.adminKey.value = '';
      const useSavedKey = Boolean(site && !adminKey);
      if (!baseUrl || (!adminKey && !useSavedKey)) {
        connectionMessage('请填写站点地址和管理员 Key。');
        return;
      }
      const remember = sitesSupported && ui.rememberSite.checked;
      const payload = useSavedKey ? {site_id: site.id} : {base_url: baseUrl, admin_key: adminKey};
      if (!useSavedKey && sitesSupported) payload.remember = remember;
      busy = 'connect';
      connectionMessage('正在验证管理员 Key，读取分组、代理和模型。');
      render();
      try {
        const data = await call('connect', payload, 30000);
        if (!identifier(data?.connection_id) || !settingsSupported || !settingsView.setCatalog(data, {reset: true})) {
          connectionMessage('未取得完整的连接或入站目录，请重新连接。');
          return;
        }
        connection = {id: data.connection_id};
        await settingsView.loadPreset(baseUrl);
        const savedId = identifier(data.saved_site_id) ? data.saved_site_id : '';
        const savedNotice = savedId && !useSavedKey && remember ? '已保存此站点。' : '';
        connectionMessage(`已读取 ${data.groups.length} 个 OpenAI 分组和 ${data.proxies.length} 个代理。${savedNotice}`);
        if (sitesSupported && (savedId || useSavedKey)) await loadSavedSites(savedId || site.id);
      } catch (error) {
        if (!localSessionExpired(error)) connectionMessage(safeMessage(error, '连接失败，请检查站点地址和管理员 Key。'));
      } finally {
        busy = '';
        render();
        loadSitesForView();
      }
    });

    ui.deleteSite.addEventListener('click', async () => {
      if (!canRequest() || connection || !sitesSupported || !selectedSiteId || sitesStatus === 'loading') return;
      busy = 'delete-site';
      render();
      try {
        applySavedSites(await call('delete-site', {site_id: selectedSiteId}), '');
        connectionMessage('已删除此站点的保存信息。');
      } catch (error) {
        if (!localSessionExpired(error)) connectionMessage(safeMessage(error, '未能删除保存信息，请稍后重试。'));
      } finally {
        busy = '';
        render();
        loadSitesForView();
      }
    });

    ui.disconnect.addEventListener('click', async () => {
      if (!canRequest() || !connection || reauthView?.hasWork()) return;
      stopBatch('后续授权已停止。');
      busy = 'disconnect';
      render();
      try {
        await call('disconnect', {connection_id: connection.id});
        for (const account of inflight) {
          if (!account.callbackBusy && !mayHaveAutoSubmitted(account) && !account.requiresLogin && account.status !== 'finishing') {
            account.status = 'canceled';
          }
        }
        clearConnection('已断开中转站。');
      } catch (error) {
        if (!connectionExpired(error) && !localSessionExpired(error)) {
          connectionMessage(safeMessage(error, '未能确认中转站是否已断开，请重新尝试。'));
        }
      } finally {
        busy = '';
        render();
      }
    });

    ui.importForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const shouldStart = event.submitter === ui.importStart;
      if (!canSubmitQueue() || (shouldStart && !canStartManually())) return;
      const concurrency = taskConcurrencySupported ? (ui.taskConcurrency?.valueAsNumber ?? defaultTaskConcurrency) : 1;
      if (shouldStart && !validConcurrency(concurrency)) {
        queueMessage('任务并发数须为 1 到 ' + maxTaskConcurrency + ' 的整数。');
        return;
      }

      const input = ui.emails.value;
      const {emails, ignored} = parseEmails(input);
      const additions = [];
      const credentials = new Map();
      let duplicate = 0;
      let overLimit = 0;
      let newAccounts = 0;
      for (const [key, {email, login}] of emails) {
        const existing = accounts.get(key);
        if (!existing && accounts.size + newAccounts >= maxAccounts) {
          overLimit += 1;
          continue;
        }
        if (login) credentials.set(key, [email, login.password, login.secret].join('----'));
        if (!existing) {
          additions.push({key, account: {email, status: 'idle', detail: '', requiresLogin: false}, login});
          newAccounts += 1;
        } else if (login && startable.has(existing.status) && !batch?.pending.includes(existing)) {
          additions.push({key, account: existing, login});
        } else if (shouldStart && existing.status === 'idle' && (!existing.requiresLogin || existing.login)) {
          additions.push({key, account: existing});
        } else duplicate += 1;
      }
      if (credentials.size && (!importSupported || !loginSupported)) {
        queueMessage('请重新启动本机工具后提交完整账号资料。');
        return;
      }

      const messages = [];
      if (duplicate) messages.push(duplicate + ' 个邮箱已在列表中');
      if (ignored) messages.push('已忽略 ' + ignored + ' 行无效内容');
      if (overLimit) messages.push('列表最多保留 ' + maxAccounts + ' 个邮箱');
      if (!additions.length && !credentials.size) {
        queueMessage(messages.join('，') || '请先输入至少一个有效邮箱。');
        return;
      }

      let settingsProblem = '';
      const prepared = shouldStart && additions.length
        ? settingsView.read(problem => { settingsProblem = problem; }) : null;
      const revision = queueRevision;
      const requestConnection = connection;
      pendingQueueTab = prepared && additions.some(({account, login}) => !login && !account.requiresLogin)
        ? prepareAuthTab() : null;
      try {
        if (credentials.size) {
          savingQueue = true;
          queueMessage('正在加密保存账号资料…');
          render();

          const payload = {lines: [...credentials.values()].join('\n')};
          let data;
          try {
            data = await call('import-accounts', payload, 30000);
          } finally {
            delete payload.lines;
          }
          const counts = ['imported', 'updated', 'unchanged'].map(key => data?.[key]);
          const savedEmails = Array.isArray(data?.records) ? new Set(data.records.map(record => record?.email?.toLowerCase())) : new Set();
          if (!Array.isArray(data?.records) || data.records.length !== credentials.size ||
              !counts.every(count => Number.isSafeInteger(count) && count >= 0) ||
              counts.reduce((total, count) => total + count, 0) !== credentials.size ||
              ![...credentials.keys()].every(email => savedEmails.has(email))) {
            throw new Error('Invalid import result');
          }

          if (revision !== queueRevision || connection !== requestConnection || !online) {
            void reauthView?.refreshRecords();
            return;
          }
          messages.unshift('已保存 ' + credentials.size + ' 个账号资料');
          void reauthView?.imported(data);
        }

        for (const {key, account, login} of additions) {
          if (login) Object.assign(account, {login, requiresLogin: true, status: 'idle', detail: ''});
          accounts.set(key, account);
        }
        if (ui.emails.value === input) ui.emails.value = '';
        if (additions.length) messages.push('列表已接收 ' + additions.length + ' 个账号');
        if (settingsProblem) messages.push(settingsProblem);
        queueMessage(messages.join('。') + '。');
        savingQueue = false;
        if (prepared && canStartManually()) {
          settingsView.savePreset();
          const rows = additions.map(({account}) => account);
          batch = {rows, pending: [...rows], prepared, concurrency, retryDelay: 1000, tab: pendingQueueTab};
          pendingQueueTab = null;
          advanceBatch();
        }
      } catch (error) {
        if (revision === queueRevision) {
          queueMessage(safeMessage(error, '暂未确认资料已保存，请查看已保存资料后重试。'));
          localSessionExpired(error);
        }
      } finally {
        savingQueue = false;
        closePendingQueueTab();
        advanceBatch();
        render();
      }
    });

    function closePendingQueueTab() {
      pendingQueueTab?.close();
      pendingQueueTab = null;
    }

    function invalidateQueueSubmission() {
      queueRevision += 1;
      closePendingQueueTab();
    }

    function stopBatch(message) {
      if (!batch) return;
      const stopped = batch;
      batch = null;
      clearTimeout(stopped.retryTimer);
      if (!stopped.tabUsed && !stopped.tabInUse) stopped.tab?.close();
      setText(ui.batchStatus, message);
    }

    ui.stopBatch.addEventListener('click', () => {
      stopBatch('已停止后续授权。运行中的账号会继续处理。');
      render();
    });

    function advanceBatch() {
      if (!batch || !canStart() || batch.retryTimer !== undefined) return;
      while (batch.pending.length && inflight.size < batch.concurrency) {
        const manualInProgress = [...inflight].some(account => !account.requiresLogin);
        const next = batch.pending.findIndex(account => account.requiresLogin || !manualInProgress);
        if (next === -1) break;
        const [account] = batch.pending.splice(next, 1);
        void start(account, batch);
      }
      if (!batch.pending.length && inflight.size === 0) {
        const accepted = batch.rows.filter(account => ['success', 'exists'].includes(account.status)).length;
        stopBatch(`接入任务已结束 · 已接入 ${accepted} / ${batch.rows.length}`);
      }
    }

    function retryWhenSlotAvailable(account, ownerBatch) {
      account.status = 'idle';
      account.detail = '后台暂时没有空位。';
      if (!ownerBatch || ownerBatch !== batch) return;
      ownerBatch.pending.unshift(account);
      if (ownerBatch.retryTimer !== undefined) return;
      ownerBatch.retryTimer = setTimeout(() => {
        ownerBatch.retryTimer = undefined;
        updateQueue();
      }, ownerBatch.retryDelay);
      ownerBatch.retryDelay = Math.min(ownerBatch.retryDelay * 2, 5000);
    }

    function prepareAuthTab() {
      let tab = null;
      try {
        tab = window.open('about:blank', '_blank');
        if (!tab) return null;
        tab.opener = null;
        if (tab.opener !== null) throw new Error('Could not detach the authorization tab');
        tab.document.title = '正在准备 OpenAI 授权';
        tab.document.body.textContent = '正在准备 OpenAI 授权，请稍等。';
        return tab;
      } catch {
        tab?.close();
        return null;
      }
    }

    function openAuthTab(tab, url) {
      try {
        if (!tab || tab.closed) return false;
        tab.location.replace(url);
        return true;
      } catch {
        return false;
      }
    }

    async function start(account, ownerBatch = null) {
      if (!(ownerBatch ? ownerBatch === batch && canStart() : canStartManually()) || !startable.has(account.status)) return;
      const rechecking = account.status === 'review';
      const prepared = ownerBatch ? ownerBatch.prepared : settingsView.read(queueMessage);
      if (!prepared) return;
      const {settings, summary} = prepared;
      const login = account.login;
      if (account.requiresLogin && !login) {
        account.status = 'failed';
        account.detail = '本次登录信息已清除。请重新粘贴此账号的三段信息后开始。';
        if (!ownerBatch) render();
        return;
      }
      if (!ownerBatch) settingsView.savePreset();
      const tab = login || rechecking ? null : ownerBatch ? ownerBatch.tab : prepareAuthTab();
      if (ownerBatch && tab) ownerBatch.tabInUse = true;
      const revision = pageRevision;
      const requestConnection = connection;
      const isCurrent = () => connection === requestConnection && inflight.has(account);
      let tabOpened = false;
      Object.assign(account, {status: 'starting', detail: '', flowId: '', accountId: undefined,
        settings, settingsSummary: summary, connectionId: requestConnection.id, authOpened: false,
        autoCallback: false, callbackBusy: false, cancelUnconfirmed: false, canceling: false, checking: false,
        statusRevision: 0, loginStage: ''});
      inflight.add(account);
      if (!ownerBatch) {
        queueMessage(rechecking ? '正在重新核对 ' + account.email + ' 的站内记录。' : '');
        render();
      }
      const payload = {connection_id: requestConnection.id, email: account.email, settings};
      delete account.login;
      if (login) {
        payload.login = login;
        if (taskConcurrencySupported) payload.task_concurrency = ownerBatch?.concurrency ?? 1;
      }
      try {
        const data = await call('start', payload, 30000);
        if (!isCurrent()) return;
        if (ownerBatch) ownerBatch.retryDelay = 1000;
        const url = openAIUrl(data?.auth_url);
        account.flowId = identifier(data?.flow_id) ? data.flow_id : '';
        if (!account.flowId || !url) {
          if (login) recordUnknown(account, '未收到完整的授权结果，请核对中转站账号列表。');
          else {
            account.status = 'failed';
            account.detail = '未取得完整的 OpenAI 授权链接，请重新开始。';
          }
          return;
        }
        if (login && data.automatic_login !== true) {
          await call('cancel', {connection_id: requestConnection.id, flow_id: account.flowId});
          if (isCurrent()) {
            account.status = 'failed';
            account.detail = '后台没有启动自动登录，请更新后台后重试。';
          }
          return;
        }
        account.status = 'pending';
        account.automaticLogin = data.automatic_login === true;
        account.autoCallback = data.auto_callback === true;
        account.authUrl = account.automaticLogin ? '' : url;
        account.loginStage = account.automaticLogin ? 'launching' : '';
        account.autoPaused = false;
        account.flowMessage = '';
        tabOpened = !account.automaticLogin && revision === pageRevision && openAuthTab(tab, url);
        if (ownerBatch && tabOpened) ownerBatch.tabUsed = true;
        account.authOpened = account.automaticLogin || tabOpened;
        account.popupMessage = account.automaticLogin ? '已启动独立 Chrome 窗口，正常登录步骤会自动完成。'
          : rechecking ? '站内核对已完成。如需继续添加这个账号，请打开下方的 OpenAI 授权页。'
          : tabOpened ? '' : '授权标签页未能自动打开。请点击下方链接继续。';
        account.callbackMessage = account.automaticLogin ? '授权回调会自动接收并入站，无需复制或回填链接。'
          : account.autoCallback ? '账号本人同意后会自动添加。授权完成后回这里查看结果。'
          : '请完成授权，再手动粘贴回调地址。';
        if (!selected) selectAccount(account);
      } catch (error) {
        if (!isCurrent() || connectionExpired(error) || localSessionExpired(error)) return;
        if (error?.status === 429 && error?.outcome === 'busy') {
          if (login && revision === pageRevision) account.login = login;
          retryWhenSlotAvailable(account, ownerBatch);
        } else if ((error?.status === 409 && error.outcome === 'busy') ||
                   (error?.status === 503 && error.outcome === 'save_failed')) {
          if (login && revision === pageRevision) account.login = login;
          account.status = 'failed';
          account.detail = safeMessage(error, error.outcome === 'save_failed'
            ? '本机未能保存账号资料。接入尚未开始，请重试。'
            : '后台已有任务在处理。待任务结束后可重新开始此账号。');
        } else if (!applyExistingAccount(account, error?.outcome, error?.message, error?.accountId)) {
          if (error?.outcome === 'unknown' || (login && (!error?.status || error.status >= 500))) {
            recordUnknown(account, safeMessage(error, '暂未确认是否已开始入站，请先核对中转站账号列表。'), error?.accountId);
          } else {
            account.status = 'failed';
            account.detail = safeMessage(error, '没收到授权链接，请重新开始。');
          }
        }
      } finally {
        delete payload.login;
        if (ownerBatch && tab) ownerBatch.tabInUse = false;
        if (!tabOpened && (!ownerBatch || (ownerBatch !== batch && !ownerBatch.tabUsed))) tab?.close();
        if (isCurrent() && account.status !== 'pending') retireFlow(account);
        if (rechecking && connection === requestConnection) queueMessage(account.email + ' · ' + rowStatus[account.status][0]);
        updateQueue();
        if (!ownerBatch && selected === account && visible && !document.hidden) {
          render();
          ui.activeTitle.focus();
        }
      }
    }

    function acceptConfirmedAccount(account, data) {
      if (data?.status !== 'success' || !hasId(data.account_id) || !isEmail(data.email) || data.email.toLowerCase() !== account.email.toLowerCase()) return false;
      const expectedId = account.settings?.expected_workspace_id?.toLowerCase();
      const businessOnly = account.settings?.workspace_policy === 'business';
      const workspace = data.workspace;
      const id = typeof workspace?.id === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(workspace.id) ? workspace.id : '';
      const plans = new Map([
        ['business', 'Business'], ['team', 'Team'], ['self_serve_business_usage_based', 'Business（按量计费）'],
        ['self_serve_business_prolite', 'Business（Pro Lite）'],
      ]);
      if ((businessOnly && (!id || !plans.has(workspace.plan))) || (expectedId && id.toLowerCase() !== expectedId)) return false;
      account.status = 'success';
      account.detail = `已添加到中转站并核对入站设置。账号 ID ${data.account_id}。`;
      if (id) {
        const type = plans.get(workspace.plan) || (/^[a-z][a-z0-9_-]{0,63}$/u.test(workspace.plan) ? workspace.plan : '');
        account.detail += ` 已核对${type ? ` ${type}` : ''}工作空间，ID ${id}。`;
      }
      return true;
    }

    ui.authLink.addEventListener('click', () => {
      if (selected && ui.authLink.hasAttribute('href')) selected.authOpened = true;
    });
    ui.authLink.addEventListener('auxclick', (event) => {
      if (event.button === 1 && selected && ui.authLink.hasAttribute('href')) selected.authOpened = true;
    });

    ui.finishForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const account = selected;
      if (!canRequest() || !account || account.status !== 'pending' || account.automaticLogin ||
          account.canceling || account.callbackBusy || account.cancelUnconfirmed) return;
      const callbackUrl = ui.callbackUrl.value.trim();
      if (!callbackUrl) return;
      ui.callbackUrl.value = '';
      const requestConnection = connection;
      const flowId = account.flowId;
      const isCurrent = () => connection === requestConnection && inflight.has(account) && account.flowId === flowId;
      account.status = 'finishing';
      account.statusRevision += 1;
      account.flowMessage = '正在确认授权并添加账号。';
      render();
      try {
        const data = await call('finish', {connection_id: account.connectionId, flow_id: flowId, callback_url: callbackUrl}, 60000);
        if (!isCurrent()) return;
        if (!applyTerminalStatus(account, data)) {
          recordUnknown(account, '没有收到完整的入站结果，请查询本次结果。', data?.account_id);
          retireFlow(account);
          showResult(account);
        }
      } catch (error) {
        if (!isCurrent() || connectionExpired(error) || localSessionExpired(error)) return;
        if (error?.outcome === 'flow_expired') {
          recordExpiredFlow(account, error);
        } else if (error?.outcome === 'invalid_callback') {
          account.status = 'pending';
          account.flowMessage = safeMessage(error, '请重新粘贴本次授权后的完整地址。');
        } else if (applyExistingAccount(account, error?.outcome, error?.message, error?.accountId)) {
          retireFlow(account);
        } else if (['unknown', 'busy'].includes(error?.outcome) || !error?.status || error.status >= 500 || (error.status === 409 && !error.outcome)) {
          const detail = error?.outcome ? safeMessage(error, '请查询本次结果。') : '暂未确认入站结果，请查询本次结果。';
          recordUnknown(account, detail, error?.accountId);
          retireFlow(account);
        } else {
          account.status = 'failed';
          account.detail = safeMessage(error, '本次授权失败，请重新开始。');
          retireFlow(account);
        }
        if (!inflight.has(account)) showResult(account);
      } finally {
        updateQueue();
        if (selected === account && visible && !document.hidden) {
          render();
          ui.callbackUrl.focus();
        }
      }
    });

    function canCheck(account) {
      return account?.status === 'pending' && (account.autoCallback || account.cancelUnconfirmed) &&
        !account.checking && !account.canceling;
    }

    function scheduleAutoCheck() {
      const eligible = canRequest() && [...inflight].some(account => canCheck(account) && !account.autoPaused);
      if (!eligible) {
        clearTimeout(autoTimer);
        autoTimer = undefined;
      } else if (autoTimer === undefined) {
        autoTimer = setTimeout(() => {
          autoTimer = undefined;
          for (const account of inflight) {
            if (!account.autoPaused) void refreshStatus(account);
          }
        }, 1000);
      }
    }

    function showResult(account) {
      queueMessage(account.email + ' · ' + rowStatus[account.status][0]);
    }

    function applyTerminalStatus(account, result) {
      const message = typeof result?.message === 'string' ? result.message : '';
      if (applyExistingAccount(account, result?.outcome || result?.status, message, result?.account_id)) {
        // A terminal lookup can report a verified duplicate or an account needing review.
      } else if (result?.status === 'failed') {
        account.status = message === '已取消这次授权。' ? 'canceled' : 'failed';
        account.detail = message || '本次授权未完成。';
      } else if (result?.status === 'unknown' || result?.status === 'success') {
        if (result.status === 'unknown' || !acceptConfirmedAccount(account, result)) {
          recordUnknown(account, message || '未收到完整的入站结果，请查询本次结果。', result.account_id);
        }
      } else {
        return false;
      }
      retireFlow(account);
      showResult(account);
      return true;
    }

    async function refreshStatus(account) {
      if (!canRequest() || !inflight.has(account) || !canCheck(account)) return;
      const requestConnection = connection;
      const flowId = account.flowId;
      const revision = account.statusRevision;
      const sameFlow = () => connection === requestConnection && account.flowId === flowId;
      const readIsCurrent = () => sameFlow() && inflight.has(account) && revision === account.statusRevision;
      account.checking = true;
      if (selected === account) ui.check.disabled = true;
      try {
        const data = await call('status', {connection_id: account.connectionId, flow_id: flowId});
        if (!readIsCurrent()) return;
        const message = typeof data?.message === 'string' ? data.message : '';
        if (data?.status === 'pending') {
          if (account.automaticLogin) {
            account.loginStage = data.login_stage || account.loginStage;
            const progress = typeof data.login_message === 'string' ? data.login_message : '';
            account.detail = progress;
            account.flowMessage = progress || '自动登录正在进行。';
          }
          if (account.cancelUnconfirmed) account.flowMessage = '授权仍在进行。可以继续授权或再次取消。';
          else if (!account.automaticLogin && (account.autoPaused || account.callbackBusy)) {
            account.flowMessage = message || '正在等待账号本人同意。';
          }
          account.autoPaused = false;
          account.callbackBusy = false;
          account.cancelUnconfirmed = false;
        } else if (data?.status === 'busy') {
          account.autoPaused = false;
          account.callbackBusy = true;
          account.flowMessage = message || '本机已收到授权，正在添加账号。';
        } else if (!applyTerminalStatus(account, data)) {
          account.autoPaused = true;
          account.flowMessage = '没有收到授权状态。请点击“查询授权状态”。';
        }
      } catch (error) {
        if (!readIsCurrent() || connectionExpired(error) || localSessionExpired(error)) return;
        if (error?.outcome === 'flow_expired') {
          recordExpiredFlow(account, error);
          showResult(account);
        } else {
          account.autoPaused = true;
          account.flowMessage = '自动查询暂时中断。请点击“查询授权状态”。';
        }
      } finally {
        if (sameFlow()) account.checking = false;
        updateQueue();
      }
    }

    ui.check.addEventListener('click', () => void refreshStatus(selected));

    async function checkResult(account) {
      if (!canRequest() || !connection || account.status !== 'unknown' || account.checking ||
          !account.flowId || account.connectionId !== connection.id) return;
      const requestConnection = connection;
      const flowId = account.flowId;
      account.checking = true;
      queueMessage('正在查询本次提交的结果。');
      render();
      try {
        const data = await call('status', {connection_id: account.connectionId, flow_id: flowId});
        if (connection !== requestConnection) return;
        const message = typeof data?.message === 'string' ? data.message : '';
        if (applyExistingAccount(account, data?.outcome || data?.status, message, data?.account_id) ||
            (data?.status === 'success' && acceptConfirmedAccount(account, data))) {
          showResult(account);
          return;
        }
        if (data?.status === 'failed' && !hasId(account.accountId)) {
          account.status = 'failed';
          account.detail = message || '本次授权未完成，可以重新开始。';
        } else {
          recordUnknown(account, message || '仍未确认入站结果，可稍后再查。', data?.account_id);
        }
        showResult(account);
      } catch (error) {
        if (connection !== requestConnection) return;
        if (applyExistingAccount(account, error?.outcome, error?.message, error?.accountId)) {
          showResult(account);
        } else if (connectionExpired(error) || localSessionExpired(error)) {
          queueMessage('中转站连接已结束，请核对站内账号列表。');
        } else if (error?.outcome === 'flow_expired') {
          account.detail = '本机授权记录已过期，请到中转站核对账号列表。';
          account.flowId = '';
          queueMessage('本机已无法查询这条记录。');
        } else {
          queueMessage('暂时查不到结果，请在连接恢复后再次查询。');
        }
      } finally {
        account.checking = false;
        updateQueue();
      }
    }

    ui.cancel.addEventListener('click', async () => {
      const account = selected;
      if (!canRequest() || !account || account.status !== 'pending' || account.canceling ||
          account.callbackBusy || account.cancelUnconfirmed) return;
      const requestConnection = connection;
      const flowId = account.flowId;
      const isCurrent = () => connection === requestConnection && inflight.has(account) && account.flowId === flowId;
      account.statusRevision += 1;
      account.canceling = true;
      render();
      try {
        const result = await call('cancel', {connection_id: account.connectionId, flow_id: flowId});
        if (!isCurrent()) return;
        if (!applyTerminalStatus(account, result)) {
          account.cancelUnconfirmed = true;
          account.flowMessage = '未能确认取消结果，请查询授权状态。';
        }
      } catch (error) {
        if (!isCurrent() || connectionExpired(error) || localSessionExpired(error)) return;
        if (error?.outcome === 'flow_expired') {
          recordExpiredFlow(account, error);
          showResult(account);
        } else {
          account.cancelUnconfirmed = true;
          account.callbackBusy = error?.outcome === 'busy';
          account.flowMessage = account.callbackBusy
            ? safeMessage(error, '授权正在处理，请查询授权状态。')
            : '未能确认取消结果，请查询授权状态。';
        }
      } finally {
        if (connection === requestConnection && account.flowId === flowId) account.canceling = false;
        updateQueue();
      }
    });

    function clearInputs() {
      ui.adminKey.value = '';
      ui.callbackUrl.value = '';
      ui.emails.value = '';
    }

    window.addEventListener('pagehide', () => {
      pageSuspended = true;
      closeSavedDetail();
      pageRevision += 1;
      invalidateQueueSubmission();
      sitesRevision += 1;
      sitesStatus = 'idle';
      stopBatch('此页面已离开。后续授权已停止。');
      render();
      scheduleAutoCheck();
      clearInputs();
      for (const account of accounts.values()) delete account.login;
    });
    window.addEventListener('pageshow', () => {
      if (pageSuspended) {
        pageSuspended = false;
        render();
        loadSitesForView();
      }
    });
    document.addEventListener('visibilitychange', scheduleAutoCheck);
    return {
      setOnline(value) {
        if (online === value) return;
        online = value;
        if (!online) {
          closeSavedDetail();
          invalidateQueueSubmission();
          sitesRevision += 1;
          sitesStatus = 'idle';
          ui.adminKey.value = '';
          stopBatch('本机连接中断。后续授权已停止。');
        }
        render();
        loadSitesForView();
      },
      resetSession,
      prepareBatchPush,
      fromHistory: (record) => reauthView?.fromHistory(record),
      setCapability(value, settingsVersion, loginVersion, sitesVersion, reauthVersion, watchVersion, importVersion, taskConcurrencyVersion, accountResultVersion) {
        const hasSettings = value === true && [1, 2].includes(settingsVersion) && Boolean(settingsView);
        settingsView?.setAccountOptionsCapability(hasSettings && settingsVersion >= 2);
        const hasLogin = Number.isInteger(loginVersion) && loginVersion >= 1;
        const hasSites = hasSettings && sitesVersion === 1;
        const hasReauth = hasSettings && Number.isInteger(reauthVersion) && reauthVersion >= 1;
        const hasWatch = hasSites && [1, 2].includes(watchVersion);
        const hasReauthConcurrency = hasReauth && reauthVersion >= 4;
        const hasWatchConcurrency = hasWatch && watchVersion >= 2;
        const hasImport = hasReauth && importVersion === 1;
        const hasTaskConcurrency = hasLogin && taskConcurrencyVersion === 1;
        const hasSavedAccountResult = hasImport && accountResultVersion === 1;
        if (supported === value && settingsSupported === hasSettings && loginSupported === hasLogin && sitesSupported === hasSites &&
            reauthSupported === hasReauth && watchSupported === hasWatch && importSupported === hasImport &&
            reauthConcurrencySupported === hasReauthConcurrency && watchConcurrencySupported === hasWatchConcurrency &&
            taskConcurrencySupported === hasTaskConcurrency && savedAccountResultSupported === hasSavedAccountResult) return;
        supported = value;
        reauthSupported = hasReauth;
        watchSupported = hasWatch;
        reauthConcurrencySupported = hasReauthConcurrency;
        watchConcurrencySupported = hasWatchConcurrency;
        importSupported = hasImport;
        if (savedAccountResultSupported && !hasSavedAccountResult) closeSavedDetail();
        savedAccountResultSupported = hasSavedAccountResult;
        settingsSupported = hasSettings;
        loginSupported = hasLogin;
        taskConcurrencySupported = hasTaskConcurrency;
        if (sitesSupported !== hasSites) resetSavedSites();
        sitesSupported = hasSites;
        if (value === false || !hasSettings) {
          clearConnection('当前运行的本机服务需要重新启动，才能连接中转站。');
          clearInputs();
        }
        render();
        loadSitesForView();
      },
      setVisible(value) {
        if (visible && !value) invalidateQueueSubmission();
        visible = value;
        if (!value) {
          clearInputs();
          closeSavedDetail();
        }
        render();
        loadSitesForView();
      },
    };
  };
})();
