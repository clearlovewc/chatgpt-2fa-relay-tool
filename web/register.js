(() => {
  'use strict';
  window.createRegistrationView = ({request, reconnect}) => {
    const el = name => document.getElementById('register' + name);
    const state = {online:false, supported:false, concurrencySupported:false, visible:false, active:false, busy:false, loading:false,
      batches:[], timer:0, pending:null, result:'', resultVerified:false, reading:false};
    const concurrencyInput = el('TaskConcurrency');
    const maxTaskConcurrency = 20;
    const taskConcurrency = () => state.concurrencySupported ? concurrencyInput.valueAsNumber : 1;
    const validConcurrency = value => Number.isInteger(value) && value >= 1 && value <= maxTaskConcurrency;
    let selection;
    const statuses = {queued:'排队中',running:'处理中',success:'已验证',failed:'未完成',needs_info:'待补充资料',
      needs_verification:'需要网站验证',interrupted:'已暂停',cancelled:'已取消'};
    const emailInput = document.createElement('input'); emailInput.type='email';
    const say = message => { el('Feedback').textContent = message; };
    const node = (tag, text, className) => {
      const item=document.createElement(tag); if(text!==undefined)item.textContent=text;
      if(className)item.className=className; return item;
    };
    function parse() {
      const rows=[], errors=[], seen=new Map();
      if(new TextEncoder().encode(el('Input').value).length>262144)errors.push('输入不能超过 256 KiB。');
      el('Input').value.split(/\r?\n/).forEach((raw,index)=>{
        if(!raw.trim())return;
        const number=index+1, split=raw.indexOf('----',raw.indexOf('@')+1);
        if(split<0){errors.push(`第 ${number} 行：请使用邮箱----URL格式。`);return;}
        const email=raw.slice(0,split).trim(), url=raw.slice(split+4).trim();
        emailInput.value=email;
        if(!email||email.length>254||emailInput.value!==email||!emailInput.validity.valid){errors.push(`第 ${number} 行：邮箱格式不正确。`);return;}
        try {
          const parsed=new URL(url);
          if(!/^https?:\/\/[^/?#]/i.test(url)||!parsed.hostname||parsed.username||parsed.password||url.length>4096||/[\s\\\u0000-\u001f\u007f-\u009f]/.test(url))throw new Error();
        } catch {errors.push(`第 ${number} 行：请填写有效的 HTTP(S) 接码网址。`);return;}
        const key=email.toLowerCase();
        if(seen.has(key)){errors.push(`第 ${number} 行：邮箱与第 ${seen.get(key)} 行重复。`);return;}
        seen.set(key,number);rows.push({email,line_number:number});
      });
      if(rows.length>100)errors.push('一次最多提交 100 个任务。');
      return {rows,errors};
    }
    function controls() {
      const parsed=parse(), invalid=parsed.errors.length>0;
      const invalidConcurrency = !validConcurrency(taskConcurrency());
      el('InputHint').textContent=invalid?parsed.errors.slice(0,6).join('\n'):parsed.rows.length?`已识别 ${parsed.rows.length} 个任务。`:'每行一个任务，最多 100 条。URL 应直接显示验证码或邮件正文。';
      el('InputHint').dataset.error=String(invalid);
      el('Input').setAttribute('aria-invalid',String(invalid));
      el('TaskConcurrencyField').hidden = !state.concurrencySupported;
      concurrencyInput.disabled = !state.concurrencySupported || !state.online || state.active || state.busy;
      concurrencyInput.setAttribute('aria-invalid', String(invalidConcurrency));
      el('Start').disabled=!state.online||!state.supported||state.active||state.busy||invalid||invalidConcurrency||!parsed.rows.length;
      el('Start').textContent=state.busy?'正在提交':state.active?'账号设置队列处理中':state.pending?'确认并继续提交':'开始设置密码与 2FA';
      el('Refresh').disabled=!state.online||!state.supported||state.loading;
      el('Input').disabled=state.busy;
      el('Batches').querySelectorAll('button[data-mutation]').forEach(button=>{
        button.disabled=!state.online||!state.supported||state.busy||state.active;
      });
      el('Batches').querySelectorAll('button[data-stop]').forEach(button=>{button.disabled=!state.online||state.busy;});
      el('Batches').querySelectorAll('button[data-read]').forEach(button=>{button.disabled=!state.online||state.reading;});
      selection?.controls();
    }
    function button(label, action, marker) {
      const item=node('button',label,'button button-secondary');item.type='button';
      if(marker)item.dataset[marker]='true';item.addEventListener('click',action);return item;
    }
    function showResult(value, verified, description) {
      state.result=value;state.resultVerified=verified;el('Results').hidden=false;
      el('ResultTitle').textContent=verified?'已验证结果':'已保存资料（尚未完成）';
      el('ResultNotice').textContent=description;
      el('ResultText').value=value;el('ResultText').classList.add('secret-masked');
      el('Reveal').textContent='显示资料';el('Reveal').setAttribute('aria-pressed','false');
      el('Results').scrollIntoView({block:'nearest',behavior:'smooth'});
    }
    function beginRead() {
      if(!state.online||state.reading)return false;
      state.reading=true;state.result='';state.resultVerified=false;
      el('ResultText').value='';el('Results').hidden=true;
      say('正在读取已保存结果…');controls();return true;
    }
    async function results(id) {
      if(!beginRead())return;
      try { const data=await request(`/api/registration/batches/${id}/results`);
        if(!data.count){say('这个批次尚无验证成功的账号。');return;}
        showResult(data.text,true,`${data.count} 条密码与 2FA 已验证的结果。刷新后可从任务历史重新读取。`);
        say(`已读取本批 ${data.count} 条成功结果。`);
      } catch(error){say(error.message);}finally{state.reading=false;controls();}
    }
    async function credentials(item) {
      if(!beginRead())return;
      try { const data=await request(`/api/registration/tasks/${item.id}/credentials`);
        const value=`${data.email}----${data.password}----${data.secret||''}`;
        showResult(value,data.verified,data.verified?'密码与 2FA 已验证。':'此资料用于找回未完成任务。密码可能尚未设置，2FA 可能尚未激活，请以任务状态为准。');
        say('已读取这条任务的保存资料。');
      } catch(error){say(error.message);}finally{state.reading=false;controls();}
    }
    async function selectedResults(items) {
      if(!beginRead())return;
      try {
        const outcome=await window.readSelectedResults(items,async item=>{
          const data=await request(`/api/registration/tasks/${encodeURIComponent(item.id)}/credentials`);
          if(data.verified!==true||!data.password||!data.secret||data.email?.toLowerCase()!==item.email?.toLowerCase())
            throw new Error('这条记录尚无完整的已验证结果。');
          return `${data.email}----${data.password}----${data.secret}`;
        });
        const summary=window.selectedResultsSummary(outcome);
        if(outcome.entries.length)showResult(outcome.entries.map(entry=>entry.data).join('\n'),true,
          summary+' 每行一条，密码与 2FA 均已验证，可一起复制或下载。');
        say(summary);
      } catch(error){say(error.message);}finally{state.reading=false;controls();}
    }
    async function resume(item) {
      if(!state.online||!state.supported||state.busy||state.active)return;
      state.busy=true;controls();
      try {await request(`/api/registration/tasks/${item.id}/resume`,{method:'POST',body:{}});say('已按已注册账号继续设置，沿用原任务保存的密码和 2FA 进度。');}
      catch(error){say(error.message);}
      finally{state.busy=false;await refresh();}
    }
    async function stop(id) {
      try {const data=await request(`/api/registration/batches/${id}/stop`,{method:'POST',body:{}});say(data.message);await refresh();}
      catch(error){say(error.message);}
    }
    function render() {
      selection.update(state.batches.flatMap(batch=>batch.items));
      const fragment=document.createDocumentFragment();let count=0;
      for(const batch of state.batches){
        const section=node('section',undefined,'register-batch');
        const heading=node('div',undefined,'register-batch-heading');
        const when=new Date(batch.created_at*1000).toLocaleString('zh-CN',{hour12:false});
        const batchLabel=node('label',undefined,'checkbox-label');
        const concurrencyLabel = state.concurrencySupported ? ` · 并发 ${batch.task_concurrency ?? 1}` : '';
        batchLabel.append(selection.groupCheckbox(batch.id,batch.items),node('strong',`${when} · ${batch.items.length} 条${concurrencyLabel}`));
        heading.append(batchLabel);
        const actions=node('div',undefined,'register-actions');
        if(batch.items.some(item=>item.has_result))actions.append(button('读取成功结果',()=>results(batch.id),'read'));
        if(batch.status==='running')actions.append(button('暂停批次',()=>stop(batch.id),'stop'));
        heading.append(actions);section.append(heading);
        for(const item of batch.items){
          count++;const row=node('div',undefined,'register-task');row.dataset.taskId=item.id;
          const content=node('div',undefined,'register-task-content');content.append(node('div',`第 ${item.line_number} 行 · ${item.email}`,'register-task-email'));
          content.append(node('p',item.message||''));
          const selectedContent=node('div',undefined,'register-task-select');
          selectedContent.append(selection.checkbox(item),content);
          const taskActions=node('div',undefined,'register-task-actions');
          taskActions.append(node('span',statuses[item.status]||'状态待确认',`badge ${item.status==='success'?'success':item.status==='running'?'running':item.status==='queued'?'neutral':'error'}`));
          if(!['success','running','queued'].includes(item.status))taskActions.append(button('继续',()=>resume(item),'mutation'));
          if(item.has_credentials)taskActions.append(button('查看已保存资料',()=>credentials(item),'read'));
          row.append(selectedContent,taskActions);section.append(row);
        }
        fragment.append(section);
      }
      el('Batches').replaceChildren(fragment);el('Empty').hidden=count>0;el('Count').textContent=`${count} 条`;
      selection.controls();
    }
    function schedule(delay=2000) {
      clearTimeout(state.timer);
      if(state.visible&&state.online&&state.supported)state.timer=setTimeout(refresh,delay);
    }
    async function refresh() {
      if(state.loading||!state.online||!state.supported){schedule();return;}
      state.loading=true;controls();
      try {
        const data=await request('/api/registration');state.active=data.active===true;state.batches=data.batches||[];
        if(state.pending){const found=state.batches.find(batch=>batch.request_id===state.pending.request_id);
          if(found){state.pending=null;say('已核对到保存的批次，正在显示真实进度。');}}
        render();
      } catch(error){say(error.message);if(error.status===401||error.status===403)reconnect();}
      finally{state.loading=false;controls();schedule(state.active||state.pending?1500:6000);}
    }
    el('Form').addEventListener('submit',async event=>{
      event.preventDefault();if(state.busy||state.active||!state.online||!state.supported)return;
      const parsed=parse();if(parsed.errors.length||!parsed.rows.length){controls();return;}
      const concurrency = taskConcurrency();
      if (!validConcurrency(concurrency)) {
        say(`任务并发数须为 1 到 ${maxTaskConcurrency} 的整数。`);
        controls();
        return;
      }
      const payload={lines:el('Input').value};
      if (state.concurrencySupported) payload.task_concurrency = concurrency;
      const signature=JSON.stringify(payload);
      if(!state.pending||state.pending.signature!==signature)state.pending={request_id:crypto.randomUUID(),signature};
      payload.request_id=state.pending.request_id;
      state.busy=true;controls();
      try {
        await request('/api/registration/batches',{method:'POST',body:payload});
        state.pending = null;
        say(`任务已保存，后台最多同时处理 ${concurrency} 个账号。`);
      }
      catch(error){
        if(error.status>=400&&error.status<500){state.pending=null;say(error.message);}
        else say('提交结果暂未确认，正在查询已保存的记录。再次提交会沿用同一标识，避免重复创建。');
      }finally{state.busy=false;await refresh();}
    });
    el('Input').addEventListener('input',controls);
    concurrencyInput.addEventListener('input', controls);
    el('Refresh').addEventListener('click',refresh);
    el('Reveal').addEventListener('click',()=>{
      const visible=el('ResultText').classList.toggle('secret-masked')===false;
      el('Reveal').setAttribute('aria-pressed',String(visible));el('Reveal').textContent=visible?'隐藏资料':'显示资料';
    });
    el('Copy').addEventListener('click',async()=>{
      try {await navigator.clipboard.writeText(state.result);say('已复制当前显示的资料。');}
      catch{el('ResultText').classList.remove('secret-masked');el('ResultText').focus();el('ResultText').select();say('已选中资料，可按 Ctrl+C 复制。');}
    });
    el('Download').addEventListener('click',()=>{
      if(!state.result)return;
      const url=URL.createObjectURL(new Blob([state.result.replace(/\r?\n/g,'\r\n')+'\r\n'],{type:'text/plain;charset=utf-8'}));
      const link=node('a');link.href=url;link.download=state.resultVerified?'registered-accounts.txt':'unfinished-registration.txt';
      document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
    });
    selection=window.createResultSelection({root:el('Batches'),all:el('SelectAllResults'),count:el('SelectedResultsCount'),
      read:el('ReadSelectedResults'),clear:el('ClearResultSelection'),
      enabled:()=>state.online&&state.supported&&!state.reading,onRead:selectedResults});
    controls();
    return {
      setCapability(version) {
        state.supported = version >= 7;
        state.concurrencySupported = version >= 8;
        if (!state.supported) say('后台尚未加载本次账号设置更新，需要重新打开本机工具。');
        controls();
      },
      setOnline(online){const changed=online!==state.online;state.online=online;controls();if(changed&&online&&state.visible)refresh();},
      setVisible(visible){state.visible=visible;if(visible)refresh();else clearTimeout(state.timer);}
    };
  };
})();
