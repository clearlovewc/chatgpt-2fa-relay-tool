(() => {
  'use strict';

  const hasResult = row => row.has_result === true;
  window.createResultSelection = ({
    root, all, count, read, clear, enabled, onRead, eligible = hasResult,
    label = row => `选择 ${row.email || '此账号'} 的结果`,
    title = row => hasResult(row) ? '读取这条已保存结果' : '暂无已验证结果，可单独查看任务资料',
    onSelectionChange = () => {},
  }) => {
    const selected = new Map();
    let rows = [];
    const selectedItems = () => [...selected.values()];
    const selectedResults = () => selectedItems().filter(hasResult);
    const select = (row, checked) => {
      if (checked && eligible(row)) selected.set(row.id, row);
      else selected.delete(row.id);
    };
    function mark(input, ids) {
      const checked = ids.filter(id => selected.has(id)).length;
      input.checked = ids.length > 0 && checked === ids.length;
      input.indeterminate = checked > 0 && checked < ids.length;
      input.disabled = !enabled() || !ids.length;
    }
    function controls() {
      const available = rows.filter(eligible);
      mark(all, available.map(row => row.id));
      count.textContent = `已选 ${selected.size} 条`;
      read.disabled = !enabled() || !selectedResults().length;
      clear.disabled = !enabled() || !selected.size;
      for (const input of root.querySelectorAll('input[data-result-select]')) {
        input.checked = selected.has(input.value);
        input.disabled = !enabled() || input.dataset.eligible !== 'true';
      }
      for (const input of root.querySelectorAll('input[data-result-select-group]')) mark(input, input.resultIds);
    }
    function selectionChanged() {
      controls();
      onSelectionChange();
    }
    all.addEventListener('change', () => {
      if (enabled()) for (const row of rows) select(row, all.checked);
      selectionChanged();
    });
    clear.addEventListener('click', () => { if (enabled()) selected.clear(); selectionChanged(); });
    read.addEventListener('click', () => {
      const results = selectedResults();
      if (enabled() && results.length) onRead(results);
    });
    return {
      controls, selectedItems,
      reset() { selected.clear(); controls(); },
      update(next, {replace = true} = {}) {
        rows = next;
        const current = new Map(rows.map(row => [row.id, row]));
        for (const id of selected.keys()) {
          const row = current.get(id);
          if (row && eligible(row)) selected.set(id, row);
          else if (row || replace) selected.delete(id);
        }
        controls();
      },
      checkbox(row) {
        const input = document.createElement('input');
        input.type = 'checkbox';
        input.value = row.id;
        input.dataset.resultSelect = '';
        input.dataset.eligible = String(eligible(row));
        input.className = 'result-select';
        input.setAttribute('aria-label', label(row));
        input.title = title(row);
        input.checked = selected.has(row.id);
        input.disabled = !enabled() || !eligible(row);
        input.addEventListener('change', () => { if (enabled()) select(row, input.checked); selectionChanged(); });
        return input;
      },
      groupCheckbox(id, items) {
        const input = document.createElement('input');
        input.type = 'checkbox';
        input.value = id;
        input.dataset.resultSelectGroup = '';
        input.className = 'result-select';
        input.resultIds = items.filter(eligible).map(row => row.id);
        input.setAttribute('aria-label', '选择本批已验证结果');
        mark(input, input.resultIds);
        input.addEventListener('change', () => {
          if (enabled()) for (const row of items) select(row, input.checked);
          selectionChanged();
        });
        return input;
      },
    };
  };

  // Read-only requests are bounded, and results retain selection order even if responses arrive out of order.
  window.readSelectedResults = async (records, read) => {
    const unique = [...new Map(records.map(record => [record.id, record])).values()];
    const outcomes = new Array(unique.length);
    let next = 0;
    async function worker() {
      while (next < unique.length) {
        const index = next++;
        const record = unique[index];
        try { outcomes[index] = {record, data: await read(record)}; }
        catch (error) { outcomes[index] = {record, error}; }
      }
    }
    await Promise.all(Array.from({length: Math.min(4, unique.length)}, worker));
    return {entries: outcomes.filter(value => !value.error), errors: outcomes.filter(value => value.error)};
  };

  window.selectedResultsSummary = ({entries, errors}) => {
    const summary = `已读取 ${entries.length} 条结果`;
    if (!errors.length) return summary + '。';
    return summary + `，${errors.length} 条读取失败。` + errors.map(({record, error}) =>
      `${record.email || '所选记录'}：${error.message || '暂未读取成功'}`).join('；') + '。勾选已保留，可重试。';
  };
})();
