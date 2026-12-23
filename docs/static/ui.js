'use strict';
const $ = s => document.querySelector(s);
const all = s => Array.from(document.querySelectorAll(s));
if ($('#rules')) {
  const rows = all('tbody tr');
  const dialog = $('#editor');
  const form = dialog.querySelector('form');
  const fields = form.elements;
  let selected = sessionStorage.getItem('net') || '';
  if (!all('.scope').some(b => b.dataset.net === selected)) selected = '';
  function filter() {
    const term = $('#query').value.toLowerCase().trim();
    const protocol = $('#protocol').value;
    const state = $('#status').value;
    let count = 0;
    for (const tr of rows) {
      const d = tr.dataset;
      const text = (tr.textContent + ' ' + d.keywords).toLowerCase();
      tr.hidden = !!((selected && d.bridge !== selected) || !text.includes(term) ||
        (protocol && !d.proto.includes(protocol)) || (state && state !== d.state));
      if (!tr.hidden) count++;
    }
    $('#result').textContent = count + ' von ' + rows.length + ' Regeln';
    $('#empty').hidden = count !== 0;
    all('.scope').forEach(b => b.classList.toggle('selected', b.dataset.net === selected));
    sessionStorage.setItem('net',selected);
  }
  function page() {
    const nets = location.hash === '#networks';
    const shares = location.hash === '#shares';
    $('#shares').hidden = !shares;
    $('#rules').hidden = $('.heading .new-rule').hidden = nets || shares;
    $('#networks').hidden = $('.heading .new-net').hidden = !nets;
    $('#page-title').textContent = shares ? 'Netzwerkfreigaben' : nets ? 'NAT-Netze' : 'Portweiterleitungen';
    all('nav a').forEach(a => a.classList.toggle('current',a.hash === (shares ? '#shares' : nets ? '#networks' : '#rules')));
    window.scrollTo(0,0);
  }
  all('[data-local-block]').forEach(form => form.onsubmit = () =>
    confirm('Den Zugriff des gesamten VPN-Gateways auf sein eigenes Netz sperren? Das blockiert auch Antworten an andere Gäste auf derselben Bridge.'));
  const copy = $('#copy-routes');
  if (copy) copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText($('#routes').textContent);
      copy.textContent = 'Kopiert';
    } catch {
      getSelection().selectAllChildren($('#routes'));
      copy.textContent = 'Markiert';
    }
  };
  window.addEventListener('hashchange',page);
  page();
  filter();
  all('.tools input,.tools select').forEach(el => el.oninput = filter);
  all('[data-net],#reset').forEach(b => b.onclick = () => {
    selected = b.dataset.net || '';
    all('.tools input,.tools select').forEach(el => el.value = '');
    if (location.hash === '#networks') location.hash = 'rules';
    filter();
  });
  function hint() {
    const d = fields.network.selectedOptions[0].dataset;
    const prefix = d.cidr.endsWith('/24') ? d.first.slice(0,d.first.lastIndexOf('.')+1) : '';
    fields.ip.placeholder = d.first;
    fields.ip.value = prefix;
    $('#range').textContent = d.first + ' – ' + d.last + ' · Gateway ' + d.gw;
    const list = $('#targets');
    list.replaceChildren();
    all('.edit').map(b => JSON.parse(b.dataset.rule)).filter(r => r.bridge === fields.network.value)
      .forEach(r => list.append(new Option(r.name,r.ip)));
  }
  const access = $('#access');
  function explain() {
    const scope = fields.scope.value;
    $('#custom').hidden = scope !== 'custom';
    fields.sources.disabled = scope !== 'custom';
    fields.sources.required = scope === 'custom';
    const target = access.dataset.wan + ':' + (fields.ext.value || 'Port');
    const who = {lan:'nur von Geräten mit Quell-IP in ' + access.dataset.lan,
      all:'von jeder Quell-IP, die den Host erreicht',
      custom:'nur von den angegebenen Quell-IPs (mit Komma trennen)'}[scope];
    access.textContent = fields.active.checked ? 'Zugriff auf ' + target + ' ' + who + '.'
      : 'Pausiert. Beim Speichern werden bestehende Weiterleitungen dieser Regel getrennt.';
  }
  for (const field of [fields.scope,fields.ext,fields.active]) field.oninput = explain;
  fields.network.onchange = hint;
  fields.ext.onchange = () => { if (!fields.port.value) fields.port.value = fields.ext.value; };
  all('.new-rule,.edit').forEach(b => b.onclick = () => {
    if (!fields.network.options.length) return $('#create').showModal();
    form.reset();
    const rule = JSON.parse(b.dataset.rule || 'null');
    dialog.querySelector('h2').textContent = rule ? 'Regel bearbeiten' : 'Neue Regel';
    if (rule || (selected && selected !== '?')) fields.network.value = rule ? rule.bridge : selected;
    hint();
    if (rule) {
      fields.id.value = b.dataset.id;
      for (const k of ['name','proto','ext','ip','port']) fields[k].value = rule[k];
      fields.active.checked = rule.active;
      fields.scope.value = rule.sources ? 'custom' : (rule.lan ? 'lan' : 'all');
      fields.sources.value = (rule.sources || []).join(', ');
    }
    explain();
    dialog.showModal();
  });
  all('.close').forEach(b => b.onclick = () => b.closest('dialog').close());
  all('.new-net').forEach(b => b.onclick = () => $('#create').showModal());
  all('.rename').forEach(b => b.onclick = () => {
    $('#rename input[name=bridge]').value = b.dataset.name;
    $('#rename input[name=label]').value = b.dataset.label;
    $('#rename').showModal();
  });
  all('.remove').forEach(b => b.onclick = () => {
    const net = b.dataset.network;
    $('#remove input[name=id]').value = b.dataset.id || '0';
    $('#remove input[name=bridge]').value = net ? b.dataset.name : '';
    $('#remove button[name=action]').value = net ? 'net-delete' : 'delete';
    $('#remove p').textContent = (net ? 'Bridge ' : 'Regel ') + b.dataset.name + ' entfernen?';
    $('#remove').showModal();
  });
  all('.inspect').forEach(b => b.onclick = () => {
    $('#info pre').textContent = b.dataset.raw;
    $('#info').showModal();
  });
  async function refreshCounts() {
    if (!document.hidden && !$('#rules').hidden) {
      const cells = all('.connections');
      try {
        const response = await fetch('/?counts=' + $('#rules').dataset.revision, {cache:'no-store'});
        if (response.status === 409) {
          cells.forEach(el => el.textContent = 'Bitte neu laden');
          return;
        }
        if (!response.ok) throw Error();
        const {counts} = await response.json();
        cells.forEach((el,i) => el.textContent = counts[i] + (counts[i] === 1 ? ' Verbindung' : ' Verbindungen'));
      } catch {
        cells.forEach(el => el.textContent = 'Anzahl unbekannt');
      }
    }
    setTimeout(refreshCounts,10000);
  }
  if (!document.body.hasAttribute('data-demo')) {
    refreshCounts();
  } else {
    document.addEventListener('submit',e => e.preventDefault());
    all('button[name=action]').forEach(b => { b.disabled = true; b.title = 'Nur Vorschau'; });
  }
}
