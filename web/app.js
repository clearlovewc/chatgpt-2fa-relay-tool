(() => {
  'use strict';
  const byId = (id) => document.getElementById(id);
  const ids = ['workspaceNav','historyNav','relayNav','workspaceView','historyView','relayView','breadcrumbCurrent','sidebarNoteTitle','sidebarNoteText','footerNote','connectionStatus','connectionText','connectionNotice','connectionNoticeText','reconnectButton','refreshButton','accountForm','accountInput','accountCount','toggleInput','systemProxy','browserLogin','skipHistoryConfirmation','preferenceStatus','formError','startButton','startButtonText','batchBadge','batchSummary','countTotal','countSuccess','countPending','countError','progressIndicator','progressMessage','resumeBox','resumeButton','batchTableWrap','batchRows','confirmationBox','confirmationCount','confirmationHint','selectAllPending','confirmationList','confirmButton','skipButton','logSection','logAccount','followButton','logViewport','emptyLogs','eventLog','resultBadge','resultEmpty','resultContent','resultSummary','resultInput','toggleResult','resultContext','copyButton','downloadButton','batchResultsButton','lastResultButton','historyFilterForm','historySearch','historyStatus','historyMessage','historyRows','historyPageInfo','historyPrev','historyNext','refreshHistoryButton','recordDialog','recordDialogMeta','closeDialogButton','historyResultInput','toggleHistoryResult','copyHistoryResult','downloadHistoryResult','toast'];
  ids.push('logoutOtherSessions','sessionCleanupHint','registerNav','registerView');
  ids.push('taskConcurrency','taskConcurrencyHint');
  ids.push('autoPushRelayOption','autoPushRelay');
  ids.push('resumeHint','closeBatchButton','newBatchButton','skipSelectedPending','batchSelectAllLabel');
  ids.push('batchResultSelection','batchSelectAllResults','batchSelectedResultsCount','batchReadSelectedResults','batchClearResultSelection',
    'historySelectAllResults','historySelectedResultsCount','historyReadSelectedResults','historyClearResultSelection');
  const ui = Object.fromEntries(ids.map(id => [id, byId(id)]));
  const sidebarBottom = document.querySelector('.sidebar-bottom');
  const state = { token:'', ready:false, connected:false, batch:null, submitting:false, actionPending:false, settingSaving:false, savedPreference:false, hasLast:false, resultLoading:false, result:'', historyResult:'', selectedPending:new Set(), selectedRecord:null, followActive:true, tableSignature:'', pendingSignature:'', logSignature:'', view:'workspace', pollTimer:null, polling:false, booting:false, uncertain:null, uncertainChecks:0, historyLoading:false, historyOffset:0, historyLimit:30, historyTotal:0, historyRequest:0, toastTimer:null };
  state.cleanupSupported=false;
  state.concurrencySupported = false;
  state.relayPushSupported = false;
  state.batchSelectionSupported = false;
  state.batchRequestVersion = 0;
  state.savedLogoutOtherSessions = false;
  state.savedAutoPushRelay = false;
  state.savedTaskConcurrency = 3;
  try {
    const saved = Number(localStorage.getItem('2fa-task-concurrency'));
    if (Number.isInteger(saved) && saved >= 1 && saved <= 20) state.savedTaskConcurrency = saved;
  } catch { /* The selected value still applies when browser storage is unavailable. */ }
  const autoPushRelayPreference = '2fa-auto-push-relay';
  try { state.savedAutoPushRelay = localStorage.getItem(autoPushRelayPreference) === 'true'; } catch {}
  ui.taskConcurrency.value = String(state.savedTaskConcurrency);
  let batchSelection,historySelection;
  const statuses = {queued:'排队中',running:'处理中',waiting_confirmation:'待确认',success:'成功',error:'未完成',skipped:'已跳过',interrupted:'已中断'};
  const relayPushStatuses = {
    queued: ['等待推送', 'neutral'], running: ['正在推送', 'running'], success: ['已推送号池', 'success'],
    already_exists: ['号池已有此账号', 'history'], failed: ['推送失败', 'error'],
    unknown: ['推送结果待核对', 'history'], interrupted: ['推送已中断', 'history'],
  };
  const stageLabels = {initialized:'尚未修改',change_started:'修改状态待确认',old_disabled:'旧密钥已关闭',enrolled:'新密钥已保存',activated:'已激活，待验证',sessions_pending:'新密钥已验证，会话待清理',verified:'新密钥验证通过'};
  class ApiError extends Error { constructor(message,status=0,outcome,accountId){super(message);this.status=status;this.outcome=outcome;this.accountId=accountId;} }
  const text = (node,value) => { const next=String(value??'');if(node.textContent!==next)node.textContent=next; };
  const batchRunning = () => state.batchSelectionSupported ? state.batch?.is_active === true : state.batch?.status === 'running';
  const activeBatch = () => batchRunning() || Boolean(state.batch && state.batch.status!=='completed');
  const newBatchBlocked = () => state.batchSelectionSupported ? batchRunning() : activeBatch();
  const batchNeedsCleanupUpgrade = () => state.batch?.logout_other_sessions===true && !state.cleanupSupported;
  const batchNeedsConcurrencyUpgrade = () => state.batch?.task_concurrency > 1 && !state.concurrencySupported;
  const batchNeedsPushUpgrade = () => state.batch?.auto_push_relay === true && !state.relayPushSupported;
  const working = () => state.submitting || state.actionPending || Boolean(state.uncertain);
  const ready = () => state.ready && state.connected && Boolean(state.token);
  const pendingItems = () => state.batch?.closed ? [] : (state.batch?.items||[]).filter(item=>item.status==='waiting_confirmation');
  const canConfirm = () => state.batchSelectionSupported
    ? !batchRunning() && pendingItems().length > 0
    : state.batch?.status==='waiting_confirmation' && !(state.batch.counts?.queued||state.batch.counts?.running||state.batch.counts?.interrupted);
  const canResume = item => state.batchSelectionSupported && !state.batch?.closed && item.can_resume === true;
  const selectedForResume = () => (batchSelection?.selectedItems() || []).filter(canResume);
  const selectedForConfirmation = () => state.batchSelectionSupported
    ? (batchSelection?.selectedItems() || []).filter(item => item.status === 'waiting_confirmation').map(item => item.id)
    : [...state.selectedPending];
  const timeValue = value => typeof value==='number' ? new Date(value>1e12?value:value*1000) : new Date(value);
  const dateText = value => { if(!value)return '—'; const date=timeValue(value);return Number.isNaN(date.getTime())?'—':date.toLocaleString('zh-CN',{hour12:false}); };
  const clockText = value => { const date=timeValue(value);return Number.isNaN(date.getTime())?'':date.toLocaleTimeString('zh-CN',{hour12:false,hour:'2-digit',minute:'2-digit',second:'2-digit'}); };
  function toast(message){clearTimeout(state.toastTimer);text(ui.toast,message);ui.toast.hidden=false;state.toastTimer=setTimeout(()=>{ui.toast.hidden=true;},4200);}
  function formError(message=''){text(ui.formError,message);ui.formError.hidden=!message;ui.accountInput.setAttribute('aria-invalid',message?'true':'false');}
  function connection(online,message=''){
    state.connected=online;ui.connectionStatus.className=`connection-status ${online?'online':'offline'}`;text(ui.connectionText,online?'已连接本机':'连接中断');
    if(online&&!state.uncertain)ui.connectionNotice.hidden=true;
    if(!online){ui.connectionNotice.hidden=false;text(ui.connectionNoticeText,message||'暂时无法连接本机服务，已开始的任务可能仍在继续。');ui.reconnectButton.hidden=false;ui.refreshButton.hidden=true;}
    controls();
  }
  function controls(){
    relayView?.setOnline(ready());
    registrationView?.setOnline(ready());
    const blocked=!ready()||working()||state.settingSaving;
    const inputBlocked = blocked || newBatchBlocked();
    ui.logoutOtherSessions.disabled=inputBlocked||!state.cleanupSupported;
    ui.taskConcurrency.disabled = inputBlocked || !state.concurrencySupported;
    ui.autoPushRelayOption.hidden = !state.relayPushSupported;
    ui.autoPushRelay.disabled = inputBlocked || !state.relayPushSupported;
    text(ui.taskConcurrencyHint, state.concurrencySupported
      ? newBatchBlocked() ? `本批次最多同时处理 ${state.batch.task_concurrency || 1} 个账号，完成一个就开始下一个。`
        : '同时处理的账号数，可选 1～20。完成一个就开始下一个，选择会自动记住。'
      : '当前后台需要重启后才能使用任务并发，现有后台仍按 1 个账号处理。');
    const cleanupUpgrade = batchNeedsCleanupUpgrade();
    const upgradeHint = cleanupUpgrade
      ? '本批次包含会话清理。请重启本机工具并刷新网页，加载活动会话核对功能后继续。'
      : '请重启本机工具并刷新网页，以加载活动会话核对功能。';
    text(ui.sessionCleanupHint, state.cleanupSupported
      ? '默认关闭。开启后，新 2FA 验证通过才按活动会话显示的城市／地区保留同地点会话，退出其他地点。此选择随批次保存。'
      : upgradeHint);
    ui.startButton.disabled=inputBlocked||state.resultLoading;
    ui.startButton.classList.toggle('is-loading',state.submitting||Boolean(state.uncertain));
    let startLabel = '开始批量更换';
    if (state.uncertain) startLabel = '正在确认请求';
    else if (state.submitting) startLabel = '正在提交';
    else if (batchRunning()) startLabel = '当前批次处理中';
    else if (newBatchBlocked()) startLabel = state.batch.status === 'waiting_confirmation' ? '请先处理待确认账号' : '请先继续未完成批次';
    text(ui.startButtonText, startLabel);
    ui.accountInput.disabled=inputBlocked;ui.toggleInput.disabled=inputBlocked;ui.systemProxy.disabled=inputBlocked;ui.browserLogin.disabled=inputBlocked;
    ui.skipHistoryConfirmation.disabled=!ready()||state.settingSaving||state.submitting||state.actionPending||Boolean(state.uncertain);
    const selected=selectedForConfirmation().length;
    const batchNeedsUpgrade = cleanupUpgrade || batchNeedsConcurrencyUpgrade() || batchNeedsPushUpgrade();
    ui.confirmButton.disabled=blocked||batchNeedsUpgrade||!canConfirm()||!selected;ui.skipButton.disabled=blocked||!canConfirm()||!selected;
    ui.selectAllPending.disabled=blocked||!canConfirm();
    ui.confirmationList.querySelectorAll('input').forEach(input=>{input.disabled=blocked||!canConfirm();input.checked=state.selectedPending.has(input.dataset.recordId);});
    const resumeSelection = selectedForResume();
    const resumeBlocked = blocked || batchRunning() || batchNeedsUpgrade;
    ui.resumeButton.disabled = resumeBlocked || (state.batchSelectionSupported
      ? !resumeSelection.length : state.batch?.status !== 'interrupted');
    text(ui.resumeButton, state.batchSelectionSupported
      ? `继续所选任务${resumeSelection.length ? `（${resumeSelection.length}）` : ''}` : '继续未完成批次');
    ui.closeBatchButton.disabled = blocked || batchRunning() || !state.batch || state.batch.closed === true;
    ui.newBatchButton.disabled = inputBlocked;
    ui.skipSelectedPending.disabled = blocked || !canConfirm() || !selected;
    ui.batchResultsButton.disabled=!ready()||working()||state.resultLoading||!(state.batch?.counts?.success>0);
    ui.lastResultButton.disabled=!ready()||working()||state.resultLoading||!state.hasLast;
    ui.copyButton.disabled=!state.result;ui.downloadButton.disabled=!state.result;
    ui.historyPrev.disabled=!ready()||state.historyLoading||state.historyOffset<=0;
    ui.historyNext.disabled=!ready()||state.historyLoading||state.historyOffset+state.historyLimit>=state.historyTotal;
    ui.refreshHistoryButton.disabled=!ready()||state.historyLoading;
    document.querySelectorAll('[data-result-id]').forEach(button=>{button.disabled=!ready()||state.resultLoading;});
    ui.historyRows.querySelectorAll('[data-resume-record]').forEach(button => {
      button.disabled = blocked || batchRunning() || state.historyLoading;
    });
    batchSelection?.controls();historySelection?.controls();
  }
  async function request(path,{method='GET',body,bootstrap=false,timeout=15000}={}){
    const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),timeout);
    try{
      const headers={Accept:'application/json'};if(!bootstrap&&state.token)headers['X-Local-Token']=state.token;if(body!==undefined)headers['Content-Type']='application/json';
      const response=await fetch(path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:'same-origin',mode:'same-origin',cache:'no-store',signal:controller.signal});
      let data;try{data=await response.json();}catch{throw new ApiError('响应暂时无法确认，请重新连接查看任务状态。',response.ok?0:response.status);}
      if(!response.ok)throw new ApiError(typeof data?.detail==='string'?data.detail:'当前操作未完成，请稍后再试。',response.status,data?.outcome,data?.account_id);
      return data;
    }catch(error){if(error instanceof ApiError)throw error;throw new ApiError('暂时无法连接本机工具。');}finally{clearTimeout(timer);}
  }
  function toggleMask(field,button,label){const visible=field.classList.contains('secret-masked');field.classList.toggle('secret-masked',!visible);button.setAttribute('aria-pressed',String(visible));button.setAttribute('aria-label',`${visible?'隐藏':'显示'}${label}`);}
  function resetMask(field,button,label){field.classList.add('secret-masked');button.setAttribute('aria-pressed','false');button.setAttribute('aria-label',`显示${label}`);}
  function clearResult(){state.result='';ui.resultInput.value='';resetMask(ui.resultInput,ui.toggleResult,'完整结果');ui.resultContent.hidden=true;ui.resultEmpty.hidden=false;ui.resultBadge.hidden=true;text(ui.resultEmpty.querySelector('h3'),'每条结果都会保留');text(ui.resultEmpty.querySelector('p'),'完成的账号可以单独查看，也可以一次导出本批成功结果。');controls();}
  function showResult(line,{summary='已读取成功结果',history=false,cleanupPending=false,context='结果已保存到本机历史记录。'}={}){
    if(typeof line!=='string'||!line.trim())throw new ApiError('没有可读取的成功结果。');
    state.result=line.trim();ui.resultInput.value=state.result;resetMask(ui.resultInput,ui.toggleResult,'完整结果');ui.resultEmpty.hidden=true;ui.resultContent.hidden=false;ui.resultBadge.hidden=false;ui.resultBadge.className=`badge ${history?'history':'success'}`;text(ui.resultBadge,history?'历史结果':'已验证');text(ui.resultSummary,summary);text(ui.resultContext,context);if(!cleanupPending)state.hasLast=true;if(cleanupPending){ui.resultBadge.className='badge history';text(ui.resultBadge,'会话待清理');}text(byId('resultTitle'),cleanupPending?'新密钥（会话待清理）':'成功结果');controls();
  }
  function badge(status){const node=document.createElement('span');node.className=`badge ${status==='success'?'success':status==='error'||status==='interrupted'?'error':status==='waiting_confirmation'?'history':status==='running'?'running':'neutral'}`;node.textContent=statuses[status]||'状态未知';return node;}
  function actionButton(label,callback,{resultId}={}){const button=document.createElement('button');button.type='button';button.className='text-button table-action';button.textContent=label;if(resultId)button.dataset.resultId=resultId;button.addEventListener('click',callback);return button;}
  function accountCell(record,selection){const cell=document.createElement('td');const email=document.createElement('strong');email.className='record-email';email.textContent=record.email||'—';const detail=document.createElement('small');detail.className='record-detail';detail.textContent=record.has_history?'已有历史记录':'首次处理';
    if(selection){const content=document.createElement('div');content.append(email,detail);const wrap=document.createElement('div');wrap.className='result-select-content';wrap.append(selection.checkbox(record),content);cell.append(wrap);}else cell.append(email,detail);return cell;}
  // Old history stores the original wording from before identity was checked separately.
  function progressText(message, running = false) {
    if (message === '浏览器登录已完成，正在核对账号身份。') {
      const status = '浏览器已收到登录标记，账号身份仍待核对。';
      return running ? status + ' 若 Chrome 显示介绍页，请在窗口中选择所需选项，后续页面有“跳过”时可逐页点击。' : status;
    }
    if (message === '网站要求通过浏览器完成后续登录或人工确认，当前自动登录尚未完成。') {
      return '浏览器登录未完成。这条记录没有区分普通引导和安全验证。';
    }
    return message || '';
  }
  function waitingForSessionReview(record) {
    return record?.status === 'interrupted' && record.cleanup_pending === true && record.has_result === true;
  }
  function statusCell(record) {
    const cell = document.createElement('td');
    const label = badge(record.status);
    if (waitingForSessionReview(record)) {
      label.className = 'badge history';
      label.textContent = '会话待清理';
    }
    const message = document.createElement('small');
    message.className = 'record-detail';
    message.textContent = progressText(record.message, record.status === 'running') || stageLabels[record.stage] || '';
    cell.append(label, message);
    const push = record.relay_push;
    if (push && Object.hasOwn(relayPushStatuses, push.status)) {
      const [name, style] = relayPushStatuses[push.status];
      const status = document.createElement('span');
      status.className = 'badge ' + style;
      status.textContent = name;
      const details = document.createElement('small');
      details.className = 'record-detail';
      details.append(status);
      if (Number.isSafeInteger(push.account_id) && push.account_id > 0) details.append(' · ID ' + push.account_id);
      if (typeof push.message === 'string' && push.message !== name) details.append(' ' + push.message);
      cell.append(details);
    }
    return cell;
  }
  function renderBatchTable(batch){
    const items=batch?.items||[];ui.batchTableWrap.hidden=!items.length;
    ui.batchResultSelection.hidden=!items.length;batchSelection.update(items);
    const signature=JSON.stringify([state.batchSelectionSupported, batch?.closed, items.map(item=>[
      item.id,item.email,item.status,item.stage,item.message,item.has_history,item.has_result,item.cleanup_pending,
      item.can_resume,item.resume_requires_relay,item.resumed_at,item.relay_push
    ])]);
    if(signature===state.tableSignature)return;state.tableSignature=signature;
    const fragment=document.createDocumentFragment();
    for(const item of items){const row=document.createElement('tr');row.dataset.recordId=item.id;row.append(accountCell(item,batchSelection),statusCell(item));const actions=document.createElement('td');const wrap=document.createElement('div');wrap.className='table-actions';wrap.append(actionButton('进度',()=>{state.selectedRecord=item.id;state.followActive=false;renderLog();}));if(item.has_result)wrap.append(actionButton(item.cleanup_pending?'查看新密钥':'查看结果',()=>readRecord(item,false),{resultId:item.id}));actions.append(wrap);row.append(actions);fragment.append(row);}
    ui.batchRows.replaceChildren(fragment);
    batchSelection.controls();
  }
  function renderConfirmation(){
    if (state.batchSelectionSupported) {
      ui.confirmationBox.hidden = true;
      return;
    }
    const items=pendingItems();ui.confirmationBox.hidden=!items.length;text(ui.confirmationCount,`${items.length} 个待确认`);
    text(ui.confirmationHint,canConfirm()?'确认后将使用本次输入的当前密钥，再次更换所选账号的 2FA。':'正在优先处理前面的账号，完成后即可确认这些历史账号。');
    const valid=new Set(items.map(item=>item.id));state.selectedPending=new Set([...state.selectedPending].filter(id=>valid.has(id)));
    const signature=items.map(item=>item.id).join('|');
    if(signature!==state.pendingSignature){
      const previous=new Set(state.pendingSignature?state.pendingSignature.split('|'):[]);for(const item of items)if(!previous.has(item.id))state.selectedPending.add(item.id);
      state.pendingSignature=signature;const fragment=document.createDocumentFragment();
      for(const item of items){const label=document.createElement('label');label.className='checkbox-label confirmation-item';const check=document.createElement('input');check.type='checkbox';check.dataset.recordId=item.id;check.checked=state.selectedPending.has(item.id);check.addEventListener('change',()=>{if(check.checked)state.selectedPending.add(item.id);else state.selectedPending.delete(item.id);updatePendingSelection();});const name=document.createElement('span');name.textContent=item.email||'—';label.append(check,name);fragment.append(label);}
      ui.confirmationList.replaceChildren(fragment);
    }
    updatePendingSelection();
  }
  function updatePendingSelection(){const count=pendingItems().length;ui.selectAllPending.checked=count>0&&state.selectedPending.size===count;ui.selectAllPending.indeterminate=state.selectedPending.size>0&&state.selectedPending.size<count;controls();}
  function renderLog(){
    const items=state.batch?.items||[];let item;
    if(state.followActive)item=items.find(record=>record.status==='running')||items.find(record=>record.status==='interrupted')||[...items].reverse().find(record=>record.events?.length)||items[0];
    else item=items.find(record=>record.id===state.selectedRecord)||items[0];
    ui.logSection.hidden=!item;if(!item)return;state.selectedRecord=item.id;text(ui.logAccount,`运行记录 · ${item.email||'当前账号'}`);
    const signature=JSON.stringify([item.id,item.events]);if(signature===state.logSignature)return;state.logSignature=signature;
    const nearBottom=ui.logViewport.scrollHeight-ui.logViewport.scrollTop-ui.logViewport.clientHeight<45;const fragment=document.createDocumentFragment();
    for(const event of item.events||[]){const row=document.createElement('li');const time=document.createElement('span');time.className='event-time';time.textContent=clockText(event.time);const content=document.createElement('span');content.className='event-text';content.textContent=progressText(event.text);row.append(time,content);fragment.append(row);}
    ui.eventLog.replaceChildren(fragment);ui.emptyLogs.hidden=Boolean(item.events?.length);if(nearBottom)ui.logViewport.scrollTop=ui.logViewport.scrollHeight;
  }
  function renderBatch(batch){
    const changed=(batch?.id||null)!==(state.batch?.id||null);const oldStatus=state.batch?.status;
    const formWasLocked = newBatchBlocked();
    if(changed){clearResult();batchSelection.reset();state.selectedPending.clear();state.pendingSignature='';state.tableSignature='';state.logSignature='';state.followActive=true;}
    state.batch = batch || null;
    const formLocked = newBatchBlocked();
    if (formLocked) {
      ui.logoutOtherSessions.checked = batch.logout_other_sessions === true;
      ui.autoPushRelay.checked = batch.auto_push_relay === true;
      ui.taskConcurrency.value = String(batch.task_concurrency || 1);
    } else if (!state.batchSelectionSupported || formWasLocked || !state.batchRendered) {
      if (state.batchSelectionSupported) ui.logoutOtherSessions.checked = state.cleanupSupported && state.savedLogoutOtherSessions;
      ui.autoPushRelay.checked = state.savedAutoPushRelay;
      ui.taskConcurrency.value = String(state.concurrencySupported ? state.savedTaskConcurrency : 1);
    }
    state.batchRendered = true;
    const status=batch?.status||'idle';const labels={idle:'等待开始',running:'处理中',waiting_confirmation:'等待确认',completed:'本批次结束',interrupted:'已中断'};
    const hasUnfinished = !batch?.closed && !!batch?.items?.some(item => canResume(item) ||
      ['queued', 'running', 'waiting_confirmation', 'error', 'interrupted'].includes(item.status));
    const canLeaveBatch = state.batchSelectionSupported && hasUnfinished;
    const idleWithUnfinished = canLeaveBatch && status === 'completed';
    const onlyRecord = batch?.items?.length === 1 ? batch.items[0] : null;
    const reviewPending = status === 'interrupted' && waitingForSessionReview(onlyRecord);
    text(ui.batchBadge, reviewPending ? '会话待清理' : idleWithUnfinished ? '有未完成项' : labels[status] || '状态待确认');
    const badgeStyles = {running:'running', waiting_confirmation:'history', interrupted:'error', completed:'success'};
    ui.batchBadge.className = 'badge ' + (reviewPending || idleWithUnfinished ? 'history' : badgeStyles[status] || 'neutral');
    ui.batchSummary.hidden=!batch;const counts=batch?.counts||{};text(ui.countTotal,counts.total||0);text(ui.countSuccess,counts.success||0);text(ui.countPending,counts.waiting_confirmation||0);text(ui.countError,(counts.error||0)+(counts.interrupted||0));
    const fallback={idle:'粘贴多条账号后，点击“开始批量更换”。',running:'正在按所选并发数处理账号，成功结果会逐条保存。',waiting_confirmation:'新账号已处理完，请确认是否再次更换已有记录的账号。',completed:'本批次已结束。成功结果已保存，其他账号的具体状态可在列表中查看。',interrupted:'本批次中途停止，点击继续可按保存记录处理未完成项。'};
    const activeCleanup = status === 'running' && batch.items.find(item => item.status === 'running' && item.stage === 'sessions_pending');
    const pendingDetails = activeBatch() && batchNeedsPushUpgrade() ? '请重新启动本机工具并刷新页面，再继续这个自动推送批次。'
      : activeCleanup ? progressText(activeCleanup.message, true) : reviewPending ? onlyRecord.message : '';
    text(ui.progressMessage, pendingDetails || (idleWithUnfinished ? '成功结果和当前进度已保存。' : batch?.message) || fallback[status] || fallback.idle);
    ui.progressIndicator.className=`progress-indicator ${status==='running'?'running':status==='interrupted'?'error':status==='completed'&&!idleWithUnfinished?'success':''}`;
    ui.resumeBox.hidden = state.batchSelectionSupported ? !canLeaveBatch : status !== 'interrupted';
    ui.closeBatchButton.hidden = !canLeaveBatch;
    ui.newBatchButton.hidden = !canLeaveBatch;
    ui.skipSelectedPending.hidden = !state.batchSelectionSupported || !pendingItems().length;
    text(ui.batchSelectAllLabel, state.batchSelectionSupported ? '全选可继续或读取的账号' : '全选本批可读取结果');
    let resumeHint = '本批次有中断任务，可以按已保存的阶段继续。';
    if (state.batchSelectionSupported) {
      resumeHint = '勾选要继续的账号，或直接开始新任务。旧任务可在历史记录中继续。';
      if (pendingItems().length) resumeHint += ' 继续所选待确认账号，即同意再次更换这些账号的 2FA。';
    }
    text(ui.resumeHint, resumeHint);
    renderBatchTable(batch);renderConfirmation();renderLog();controls();
    if(state.view==='history'&&(changed||oldStatus!==status)&&!state.historyLoading)loadHistory();
  }
  function schedulePoll(delay=1200){clearTimeout(state.pollTimer);state.pollTimer=setTimeout(poll,delay);}
  function reconcileUncertain(){
    const pending=state.uncertain;if(!pending)return;
    let resolved=false;
    if(pending.kind==='submit')resolved=Boolean(state.batch&&state.batch.id!==pending.batchId);
    else if(state.batch?.id===pending.batchId){
      if (pending.kind === 'close') resolved = state.batch.closed === true;
      else if (pending.kind === 'resume' && pending.resumeBefore) {
        resolved = pending.ids.every(id => {
          const record = state.batch.items.find(item => item.id === id);
          return record?.resumed_at != null && record.resumed_at !== pending.resumeBefore[id];
        });
      }
      else if(pending.kind==='resume')resolved=state.batch.status!=='interrupted';
      else resolved=pending.ids.every(id=>{const item=state.batch.items.find(record=>record.id===id);return item&&item.status!=='waiting_confirmation';});
    }
    if (resolved) {
      state.uncertain = null;
      state.uncertainChecks = 0;
      ui.connectionNotice.hidden = true;
      if (pending.kind === 'submit') {
        ui.accountInput.value = '';
        updateCount();
      }
      if (pending.fromHistory) showBatchWorkspace();
      controls();
      return;
    }
    state.uncertainChecks+=1;ui.connectionNotice.hidden=false;ui.reconnectButton.hidden=true;ui.refreshButton.hidden=state.uncertainChecks<5;text(ui.connectionNoticeText,state.uncertainChecks<5?'正在核对刚才的操作，请不要重复提交。':'尚未确认刚才的操作。请刷新页面查看保存的状态，再决定下一步。');controls();
  }
  async function poll(){
    if(state.polling||state.booting||state.actionPending||state.submitting){schedulePoll();return;}if(!state.token||!state.ready){bootstrap();return;}
    state.polling=true;
    const version = state.batchRequestVersion;
    try {
      const data = await request('/api/batch');
      if (version !== state.batchRequestVersion) return;
      connection(true);renderBatch(data.batch);reconcileUncertain();
    }
    catch(error){if(version===state.batchRequestVersion){connection(false,error.message);if(error.status===401||error.status===403){state.token='';state.ready=false;}}}
    finally{state.polling=false;if(activeBatch()||state.uncertain||!state.connected)schedulePoll(state.connected?1200:2500);}
  }
  async function bootstrap(){
    if(state.booting)return;state.booting=true;clearTimeout(state.pollTimer);
    try{
      const data=await request('/api/bootstrap',{bootstrap:true});
      registrationView?.setCapability(data.registration_version);
      if(data.app!=='chatgpt-2fa-local-web'||data.api_version!==2){relayView?.setCapability(false);state.token='';state.ready=false;connection(false,'本地服务需要完成更新。请在服务更新后刷新页面。');ui.reconnectButton.hidden=true;ui.refreshButton.hidden=false;return;}
      if(typeof data.token!=='string'||!data.token)throw new ApiError('页面会话尚未准备好，请重新连接。');
      if(state.token&&state.token!==data.token)relayView?.resetSession();
      state.cleanupSupported=Number.isInteger(data.session_cleanup_version)&&data.session_cleanup_version>=5;if(!state.cleanupSupported)ui.logoutOtherSessions.checked=false;
      state.concurrencySupported = Number.isInteger(data.task_concurrency_version) && data.task_concurrency_version >= 1;
      state.batchSelectionSupported = Number.isInteger(data.batch_selection_version) && data.batch_selection_version >= 1;
      state.relayPushSupported = Number.isInteger(data.auto_push_relay_version) && data.auto_push_relay_version >= 1
        && typeof relayView?.prepareBatchPush === 'function';
      state.token=data.token;state.ready=true;relayView?.setCapability(data.relay_oauth===true,data.relay_settings_version,data.relay_login_version,data.relay_saved_sites_version,data.relay_reauth_version,data.relay_watch_version,data.relay_import_version,data.task_concurrency_version,data.relay_account_result_version);state.hasLast=Boolean(data.has_last_result);state.savedPreference=data.settings?.skip_history_confirmation===true;ui.skipHistoryConfirmation.checked=state.savedPreference;connection(true);renderBatch(data.batch);reconcileUncertain();if(state.view==='history')loadHistory();
    }catch(error){state.token='';state.ready=false;connection(false,error.message);}
    finally{state.booting=false;controls();if(activeBatch()||state.uncertain||!state.connected)schedulePoll(state.connected?1200:3000);}
  }
  function updateCount(){const count=ui.accountInput.value.split(/\r?\n/).filter(line=>line.trim()).length;text(ui.accountCount,`${count} 个账号`);}
  function saveTaskConcurrency(value) {
    state.savedTaskConcurrency = value;
    try { localStorage.setItem('2fa-task-concurrency', String(value)); } catch { /* Optional preference storage. */ }
  }
  ui.taskConcurrency.addEventListener('change', () => {
    const value = Number(ui.taskConcurrency.value);
    if (Number.isInteger(value) && value >= 1 && value <= 20) saveTaskConcurrency(value);
  });
  ui.autoPushRelay.addEventListener('change', () => {
    state.savedAutoPushRelay = ui.autoPushRelay.checked;
    try { localStorage.setItem(autoPushRelayPreference, String(state.savedAutoPushRelay)); } catch {}
    if (!ui.formError.hidden) formError();
  });
  ui.logoutOtherSessions.addEventListener('change', () => { state.savedLogoutOtherSessions = ui.logoutOtherSessions.checked; });
  ui.accountForm.addEventListener('submit',async event=>{
    event.preventDefault();if(!ready()||working()||newBatchBlocked()||state.settingSaving||state.resultLoading)return;
    const lines=ui.accountInput.value.trim();const accounts=lines.split(/\r?\n/).filter(line=>line.trim());
    const taskConcurrency = state.concurrencySupported ? Number(ui.taskConcurrency.value) : 1;
    if (!Number.isInteger(taskConcurrency) || taskConcurrency < 1 || taskConcurrency > 20) {
      formError('任务并发数请填写 1～20 的整数。');
      return;
    }
    if(!lines){formError('请粘贴至少一条账号信息。');return;}if(accounts.length>500){formError('每批最多 500 个账号，请分批处理。');return;}
    for(let index=0;index<accounts.length;index++){const line=accounts[index];if(line.length>8192||line.indexOf('----')<0||line.indexOf('----')===line.lastIndexOf('----')){formError(`第 ${index+1} 条格式不正确，请使用“邮箱----密码----当前2FA密钥”。`);return;}}
    const payload = {
      lines, use_system_proxy: ui.systemProxy.checked, browser_login: ui.browserLogin.checked,
      skip_history_confirmation: ui.skipHistoryConfirmation.checked,
    };
    if (state.concurrencySupported) payload.task_concurrency = taskConcurrency;
    if (state.cleanupSupported) payload.logout_other_sessions = ui.logoutOtherSessions.checked;
    if (state.relayPushSupported && ui.autoPushRelay.checked) {
      try {
        payload.relay_push = relayView.prepareBatchPush();
        payload.auto_push_relay = true;
      } catch (error) {
        formError(error.message);
        return;
      }
    }
    formError();state.submitting=true;state.batchRequestVersion++;const previousId=state.batch?.id||null;controls();
    if (state.concurrencySupported) saveTaskConcurrency(taskConcurrency);
    try{const data=await request('/api/batches',{method:'POST',body:payload});if(!data.batch?.id)throw new ApiError('批次提交结果尚未确认。');ui.accountInput.value='';updateCount();renderBatch(data.batch);schedulePoll(300);}
    catch(error){if(!error.status||error.status>=500){state.uncertain={kind:'submit',batchId:previousId};state.uncertainChecks=0;connection(false,'提交结果暂未确认，正在查询已保存的批次。请不要重复提交。');schedulePoll(700);}else{formError(error.message);if(error.status===409)schedulePoll(100);if(error.status===401||error.status===403)bootstrap();}}
    finally{state.submitting=false;controls();}
  });
  function showBatchWorkspace() {
    if (state.view !== 'workspace') location.hash = '#workspace';
  }
  async function batchAction(kind, historyRecord = null) {
    if (!ready() || working() || state.settingSaving || batchRunning()) return;
    const batchId = historyRecord?.batch_id || state.batch?.id;
    if (!batchId) return;

    const payload = {};
    let resumeBefore;
    let requiresRelay = false;
    if (kind === 'resume' && state.batchSelectionSupported) {
      const records = historyRecord ? [historyRecord] : selectedForResume();
      if (!records.length) return;
      payload.record_ids = records.map(record => record.id);
      resumeBefore = Object.fromEntries(records.map(record => [record.id, record.resumed_at]));
      requiresRelay = records.some(record => record.resume_requires_relay === true);
    } else if (kind !== 'close') {
      if (kind !== 'resume') {
        payload.record_ids = selectedForConfirmation();
        if (!canConfirm() || !payload.record_ids.length) return;
      }
      requiresRelay = kind !== 'skip' && state.batch.auto_push_relay === true;
    }
    if ((kind === 'resume' || kind === 'confirm') && !historyRecord &&
        (batchNeedsCleanupUpgrade() || batchNeedsConcurrencyUpgrade() || batchNeedsPushUpgrade())) return;
    if (requiresRelay) {
      try {
        payload.relay_push = relayView.prepareBatchPush({resume: true});
      } catch (error) {
        toast(error.message);
        return;
      }
    }
    state.actionPending = true;
    state.batchRequestVersion++;
    controls();
    try {
      const data = await request(`/api/batches/${encodeURIComponent(batchId)}/${kind}`, {method:'POST', body:payload});
      if (!data.batch?.id) throw new ApiError('操作结果尚未确认。');
      renderBatch(data.batch);
      if (historyRecord) showBatchWorkspace();
      if (kind === 'close') toast('本批次已结束，任务记录已保留。');
      schedulePoll(300);
    } catch (error) {
      if (!error.status || error.status >= 500) {
        state.uncertain = {kind, batchId, ids:payload.record_ids || [], resumeBefore, fromHistory:!!historyRecord};
        state.uncertainChecks = 0;
        connection(false, '操作结果暂未确认，正在查询批次状态。请不要重复操作。');
        schedulePoll(700);
      } else {
        toast(error.message);
        schedulePoll(200);
      }
    } finally {
      state.actionPending = false;
      controls();
    }
  }
  ui.confirmButton.addEventListener('click',()=>batchAction('confirm'));ui.skipButton.addEventListener('click',()=>batchAction('skip'));ui.resumeButton.addEventListener('click',()=>batchAction('resume'));
  ui.closeBatchButton.addEventListener('click', () => batchAction('close'));
  ui.newBatchButton.addEventListener('click', () => ui.accountInput.focus());
  ui.skipSelectedPending.addEventListener('click', () => batchAction('skip'));
  ui.selectAllPending.addEventListener('change',()=>{state.selectedPending=ui.selectAllPending.checked?new Set(pendingItems().map(item=>item.id)):new Set();updatePendingSelection();});
  ui.skipHistoryConfirmation.addEventListener('change',async()=>{
    if(!ready()||state.settingSaving)return;state.settingSaving=true;const requested=ui.skipHistoryConfirmation.checked;text(ui.preferenceStatus,'正在保存默认选项…');controls();
    try{const data=await request('/api/settings',{method:'POST',body:{skip_history_confirmation:requested}});state.savedPreference=data.settings?.skip_history_confirmation===true;ui.skipHistoryConfirmation.checked=state.savedPreference;text(ui.preferenceStatus,'默认选项已保存。当前已等待确认的账号仍需手动确认。');}
    catch(error){ui.skipHistoryConfirmation.checked=state.savedPreference;text(ui.preferenceStatus,'默认选项暂未确认，请重新连接后查看。');toast(error.message);if(!error.status||error.status>=500){connection(false,'正在重新读取默认选项，避免使用未确认的设置。');bootstrap();}}
    finally{state.settingSaving=false;controls();}
  });
  async function readRecord(record,inHistory){
    if(!ready()||state.resultLoading||!record.has_result)return;state.resultLoading=true;controls();const batchId=state.batch?.id;
    try{const data=await request(`/api/history/${encodeURIComponent(record.id)}/result`);if(typeof data.line!=='string'||!data.line.trim())throw new ApiError('该条记录尚无可读取的成功结果。');
      if(inHistory){text(byId('recordDialogTitle'),data.cleanup_pending?'新密钥已验证，会话清理未完成':'已保存的更换记录');text(ui.recordDialog.querySelector('.dialog-note'),data.cleanup_pending?'新密钥已保存。继续原任务只会清理会话。':'这里读取的是已保存记录，不会再次修改账号。');state.historyResult=data.line.trim();ui.historyResultInput.value=state.historyResult;resetMask(ui.historyResultInput,ui.toggleHistoryResult,'历史结果');text(ui.recordDialogMeta,`${record.email} · ${dateText(record.finished_at||record.created_at)}`);if(!ui.recordDialog.open)ui.recordDialog.showModal();}
      else if(state.batch?.id===batchId)showResult(data.line,{summary:data.cleanup_pending?'新密钥已验证，会话清理尚未完成':`已读取 ${record.email} 的成功结果`,cleanupPending:data.cleanup_pending===true,context:data.cleanup_pending?'可复制新密钥。继续这条任务会从会话清理开始。':'这是本条任务已经验证并保存的结果。读取不会再次修改账号。'});
    }catch(error){toast(error.message);}finally{state.resultLoading=false;controls();}
  }
  async function readSelectedRecords(records,inHistory){
    if(!ready()||state.resultLoading||!records.length)return;
    state.resultLoading=true;
    const batchId=state.batch?.id;
    if(inHistory){state.historyResult='';ui.historyResultInput.value='';if(ui.recordDialog.open)ui.recordDialog.close();text(ui.historyMessage,'正在读取所选结果…');}
    else clearResult();
    controls();
    try{
      const outcome=await window.readSelectedResults(records,async record=>{
        const data=await request(`/api/history/${encodeURIComponent(record.id)}/result`);
        if(typeof data.line!=='string'||!data.line.trim())throw new ApiError('这条记录尚无已验证结果。');
        return data;
      });
      const summary=window.selectedResultsSummary(outcome);
      const pending=outcome.entries.filter(entry=>entry.data.cleanup_pending===true).length;
      const note='每行一条，可一起复制或下载。'+(pending?`其中 ${pending} 条新密钥已验证，但会话清理尚未完成；读取不会继续清理。`:'这些结果已经验证并保存，读取不会再次修改账号。');
      if(inHistory)text(ui.historyMessage,summary);
      else if(state.batch?.id===batchId)text(ui.resultContext,summary);
      if(outcome.entries.length){
        const lines=outcome.entries.map(entry=>entry.data.line.trim()).join('\n');
        if(inHistory){
          state.historyResult=lines;ui.historyResultInput.value=lines;resetMask(ui.historyResultInput,ui.toggleHistoryResult,'历史结果');
          text(byId('recordDialogTitle'),pending?'所选历史结果（含会话待清理）':'所选历史结果');
          text(ui.recordDialogMeta,summary);text(ui.recordDialog.querySelector('.dialog-note'),note);
          if(!ui.recordDialog.open)ui.recordDialog.showModal();
        }else if(state.batch?.id===batchId)showResult(lines,{summary,cleanupPending:pending>0,context:note});
      }
      toast(outcome.errors.length?`已读取 ${outcome.entries.length} 条，${outcome.errors.length} 条失败，勾选已保留。`:`已读取 ${outcome.entries.length} 条所选结果。`);
      if(!inHistory&&state.batch?.id===batchId&&!outcome.entries.length){text(ui.resultEmpty.querySelector('h3'),'所选结果暂未读取成功');text(ui.resultEmpty.querySelector('p'),summary);}
    }catch(error){if(inHistory)text(ui.historyMessage,error.message);toast(error.message);}
    finally{state.resultLoading=false;controls();}
  }
  ui.batchResultsButton.addEventListener('click',async()=>{
    if(!ready()||state.resultLoading||!state.batch?.counts?.success)return;state.resultLoading=true;controls();const batchId=state.batch.id;
    try{const data=await request(`/api/batches/${encodeURIComponent(batchId)}/results`);if(state.batch?.id===batchId)showResult(data.line,{summary:`已读取本批 ${data.count||0} 条成功结果`,context:'仅包含已经通过新密钥登录验证的账号，每行一条。其他状态可在批次列表和历史中查看。'});}catch(error){toast(error.message);}finally{state.resultLoading=false;controls();}
  });
  ui.lastResultButton.addEventListener('click',async()=>{
    if(!ready()||state.resultLoading)return;state.resultLoading=true;controls();const batchId=state.batch?.id||null;
    try{const data=await request('/api/result/latest');if((state.batch?.id||null)===batchId)showResult(data.line,{summary:'已读取最近保存的单条结果',history:true,context:'这是之前保存的结果，本次读取不会再次修改账号。'});}catch(error){toast(error.message);}finally{state.resultLoading=false;controls();}
  });
  function renderHistory(records){
    historySelection.update(records,{replace:false});
    const fragment=document.createDocumentFragment();
    for (const record of records) {
      const row = document.createElement('tr');
      row.dataset.recordId = record.id;
      const account = accountCell(record, historySelection);
      account.querySelector('.record-detail').textContent = dateText(record.finished_at || record.started_at || record.created_at);
      const mode = document.createElement('td');
      mode.textContent = record.has_history ? '再次处理' : '首次处理';
      const actions = document.createElement('td');
      const buttons = document.createElement('div');
      buttons.className = 'table-actions';
      if (record.has_result) buttons.append(actionButton(record.cleanup_pending ? '查看新密钥' : '查看结果', () => readRecord(record,true), {resultId:record.id}));
      if (state.batchSelectionSupported && record.can_resume === true && record.batch_id) {
        const label = record.status === 'waiting_confirmation' ? '确认并继续' : '继续任务';
        const button = actionButton(label, () => batchAction('resume', record));
        button.dataset.resumeRecord = record.id;
        buttons.append(button);
      }
      if (record.has_result && record.email) buttons.append(actionButton('重授权', () => openReauthForRecord(record)));
      if (!buttons.childElementCount) {
        const note = document.createElement('span');
        note.className = 'record-muted';
        note.textContent = '暂无已验证结果';
        buttons.append(note);
      }
      actions.append(buttons);
      row.append(account, mode, statusCell(record), actions);
      fragment.append(row);
    }
    ui.historyRows.replaceChildren(fragment);
    historySelection.controls();
  }
  async function loadHistory(){
    if(!ready())return;
    const filter=JSON.stringify([ui.historySearch.value.trim(),ui.historyStatus.value]);
    if(state.historyFilter!==filter){historySelection.reset();state.historyOffset=0;state.historyFilter=filter;}
    const requestId=++state.historyRequest;state.historyLoading=true;text(ui.historyMessage,'正在读取历史记录…');controls();
    const params=new URLSearchParams({q:ui.historySearch.value.trim(),status:ui.historyStatus.value,offset:String(state.historyOffset),limit:String(state.historyLimit)});
    try{const data=await request(`/api/history?${params}`);if(requestId!==state.historyRequest)return;const records=Array.isArray(data.records)?data.records:[];state.historyTotal=Number(data.total)||0;renderHistory(records);text(ui.historyMessage,records.length?'记录保存在本机，刷新页面后仍可查询。':'当前条件下没有历史记录。');text(ui.historyPageInfo,state.historyTotal?`第 ${state.historyOffset+1}–${Math.min(state.historyOffset+records.length,state.historyTotal)} 条，共 ${state.historyTotal} 条`:'0 条记录');}
    catch(error){if(requestId===state.historyRequest){text(ui.historyMessage,error.message);renderHistory([]);}}
    finally{if(requestId===state.historyRequest){state.historyLoading=false;controls();}}
  }
  function openReauthForRecord(record){
    location.hash='#relay';
    switchView();
    relayView?.fromHistory(record);
  }
  function switchView(){
    const views=[
      ['workspace',ui.workspaceView,ui.workspaceNav,'批量更换'],
      ['history',ui.historyView,ui.historyNav,'历史记录'],
      ['relay',ui.relayView,ui.relayNav,'中转站上号'],
    ];
    if(ui.registerView&&ui.registerNav)views.push(['register',ui.registerView,ui.registerNav,'设置密码与 2FA']);
    const selectedView=views.find(([key])=>location.hash===`#${key}`)??views[0];
    state.view=selectedView[0];
    for(const [key,panel,nav,label] of views){
      const current=state.view===key;
      panel.hidden=!current;
      nav.classList.toggle('active',current);
      if(current){nav.setAttribute('aria-current','page');text(ui.breadcrumbCurrent,label);}
      else nav.removeAttribute('aria-current');
    }
    relayView?.setVisible(state.view==='relay');
    registrationView?.setVisible(state.view==='register');
    const notes={
      workspace:['进度与结果自动保存','每一次更换都有记录，刷新后也能继续查看。','记录保存在本机，完整结果按需查看'],
      relay:['自动登录与入站','完整账号资料在本机加密保存，刷新页面后仍可查看。','账号资料加密保存在本机 · 接入进度保留至本页关闭'],
      register:['账号设置进度自动保存','每行邮箱----URL，通过邮件验证设置密码与 2FA。','资料加密保存在本机，成功结果可随时读取'],
    };
    const [noteTitle,noteText,footerNote]=notes[state.view]??notes.workspace;
    text(ui.sidebarNoteTitle,noteTitle);
    text(ui.sidebarNoteText,noteText);
    text(ui.footerNote,footerNote);
    sidebarBottom.hidden=state.view==='register';
    if(state.view==='history')loadHistory();
  }
  ui.historyFilterForm.addEventListener('submit',event=>{event.preventDefault();historySelection.reset();state.historyOffset=0;loadHistory();});
  ui.historyStatus.addEventListener('change',()=>{historySelection.reset();state.historyOffset=0;loadHistory();});
  ui.refreshHistoryButton.addEventListener('click',()=>loadHistory());
  ui.historyPrev.addEventListener('click',()=>{state.historyOffset=Math.max(0,state.historyOffset-state.historyLimit);loadHistory();});
  ui.historyNext.addEventListener('click',()=>{if(state.historyOffset+state.historyLimit<state.historyTotal){state.historyOffset+=state.historyLimit;loadHistory();}});
  async function copy(value,field,button,label){
    if(!value)return;
    try{if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(value);else{const buffer=document.createElement('textarea');buffer.className='clipboard-buffer';buffer.value=value;buffer.setAttribute('readonly','');document.body.append(buffer);buffer.select();try{if(!document.execCommand('copy'))throw new Error();}finally{buffer.remove();}}toast('已复制完整结果。');}
    catch{field.classList.remove('secret-masked');button.setAttribute('aria-pressed','true');button.setAttribute('aria-label',`隐藏${label}`);field.focus();field.select();toast('浏览器未允许自动复制，请按 Ctrl+C 复制已选中的结果。');}
  }
  function download(value,name){if(!value)return;const url=URL.createObjectURL(new Blob([value.replace(/\r?\n/g,'\r\n')+'\r\n'],{type:'text/plain;charset=utf-8'}));const link=document.createElement('a');link.href=url;link.download=name;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);toast('已准备下载完整结果。');}
  ui.copyButton.addEventListener('click',()=>copy(state.result,ui.resultInput,ui.toggleResult,'完整结果'));ui.downloadButton.addEventListener('click',()=>download(state.result,'chatgpt-2fa-results.txt'));
  ui.copyHistoryResult.addEventListener('click',()=>copy(state.historyResult,ui.historyResultInput,ui.toggleHistoryResult,'历史结果'));ui.downloadHistoryResult.addEventListener('click',()=>download(state.historyResult,'chatgpt-2fa-history-result.txt'));
  ui.toggleInput.addEventListener('click',()=>toggleMask(ui.accountInput,ui.toggleInput,'账号信息'));ui.toggleResult.addEventListener('click',()=>toggleMask(ui.resultInput,ui.toggleResult,'完整结果'));ui.toggleHistoryResult.addEventListener('click',()=>toggleMask(ui.historyResultInput,ui.toggleHistoryResult,'历史结果'));
  ui.closeDialogButton.addEventListener('click',()=>ui.recordDialog.close());ui.recordDialog.addEventListener('close',()=>{state.historyResult='';ui.historyResultInput.value='';});
  ui.followButton.addEventListener('click',()=>{state.followActive=true;renderLog();});ui.accountInput.addEventListener('input',()=>{updateCount();if(!ui.formError.hidden)formError();});
  ui.reconnectButton.addEventListener('click',()=>bootstrap());ui.refreshButton.addEventListener('click',()=>location.reload());
  window.addEventListener('hashchange',switchView);window.addEventListener('online',()=>bootstrap());window.addEventListener('offline',()=>connection(false));
  document.addEventListener('visibilitychange',()=>{if(!document.hidden){if(activeBatch()||!state.connected||state.uncertain)schedulePoll(100);if(state.view==='history')loadHistory();}});
  const relayView=window.createRelayView?.({request,reconnect:bootstrap});
  const registrationView=window.createRegistrationView?.({request,reconnect:bootstrap});
  const resultSelection=(prefix,root,onRead,options)=>window.createResultSelection({root,
    all:ui[`${prefix}SelectAllResults`],count:ui[`${prefix}SelectedResultsCount`],read:ui[`${prefix}ReadSelectedResults`],
    clear:ui[`${prefix}ClearResultSelection`],enabled:()=>ready()&&!state.resultLoading&&(prefix!=='history'||!state.historyLoading),onRead,...options});
  batchSelection=resultSelection('batch',ui.batchRows,records=>readSelectedRecords(records,false),{
    eligible: item => item.has_result === true || canResume(item),
    label: item => `选择 ${item.email || '此账号'} 的${canResume(item) ? '任务' : '结果'}`,
    title: item => canResume(item) ? '勾选后可继续此任务' : item.has_result ? '读取这条已保存结果' : '暂无可继续任务或已验证结果',
    onSelectionChange: controls,
  });
  historySelection=resultSelection('history',ui.historyRows,records=>readSelectedRecords(records,true));
  switchView();updateCount();bootstrap();
})();
