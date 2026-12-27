'use strict';
const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
const csrf=$('meta[name="csrf-token"]').content;
let experimentResult=null, experimentConfig=null, output='', benchRows=[], cart=[], configured=false;
const titles={overview:'Overview',shop:'Demo storefront',vault:'Order vault',engine:'Encryption studio',attacks:'Security experiments',benchmarks:'Performance',bytes:'Image & byte lab'};
function notify(text){$('#notice').textContent=text;$('#notice').hidden=false;clearTimeout(notify.timer);notify.timer=setTimeout(()=>$('#notice').hidden=true,6500);}
function el(tag,text,cls){let n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;}
async function api(url,data,form=false){let options={headers:{}};if(data!==undefined){options.method='POST';options.headers['X-CSRF-Token']=csrf;if(form)options.body=data;else{options.headers['Content-Type']='application/json';options.body=JSON.stringify(data);}}const res=await fetch(url,options);if(!res.ok){let msg;try{msg=(await res.json()).error;}catch{msg='Request failed.';}throw new Error(msg);}return res.headers.get('Content-Type')?.includes('application/json')?res.json():res.blob();}
async function busy(button,action){let old=button.textContent;button.disabled=true;button.textContent='Working…';try{await action();}catch(e){notify(e.message);}finally{button.disabled=false;button.textContent=old;}}
function download(content,name,type='text/plain;charset=utf-8'){const blob=content instanceof Blob?content:new Blob([content],{type});const a=el('a');a.href=URL.createObjectURL(blob);a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);}
let firstGo=true;
function go(page){if(!titles[page])page='overview';const quietStart=firstGo&&page==='overview'&&!location.hash;firstGo=false;$$('.page').forEach(p=>p.hidden=p.id!==page);$$('.nav').forEach(n=>n.classList.toggle('active',n.dataset.page===page));$('#page-label').textContent=titles[page];if(!quietStart&&location.hash!=='#'+page)history.replaceState(null,'','#'+page);if(page==='vault')loadStatus().catch(e=>notify(e.message));window.scrollTo(0,0);}
$$('[data-page]').forEach(n=>n.addEventListener('click',()=>go(n.dataset.page)));$$('[data-go]').forEach(n=>n.addEventListener('click',()=>go(n.dataset.go)));window.addEventListener('hashchange',()=>go(location.hash.slice(1)));
const config=$('#config-template').content.cloneNode(true);$('#engine-config').append(config);
function getConfig(){return {mode:$('#engine-config .mode').value,keys:{vigenere:$('.key-v').value,columnar:$('.key-c').value,vigenere2:$('.key-v2').value,columnar2:$('.key-c2').value}};}
function syncConfig() {
  const d = getConfig();
  $$('.round2').forEach(node => node.hidden = d.mode !== 'double');
  $('.key-v').closest('label').hidden = d.mode === 'columnar';
  $('.key-c').closest('label').hidden = d.mode === 'vigenere';
  $('#key-help').textContent = 'Only keys used by this mode are shown. Keys are ASCII letters; spaces and punctuation do not advance the Vigenère key.';
  $('#checkout-config').replaceChildren(el('p', 'Automatic server-side encryption · No customer key entry.', 'small muted'));
}
function markStale() {
  if (experimentResult) {
    $('#stale-notice').hidden = false;
    $('#pdf-report').disabled = true;
  }
}
$$('#engine-config input, #engine-config select').forEach(n=>n.addEventListener('input', () => { syncConfig(); markStale(); }));syncConfig();
$('#plaintext').addEventListener('input', markStale);
function table(selector,headers,rows){const t=$(selector);t.replaceChildren();let head=el('thead'),tr=el('tr');headers.forEach(h=>tr.append(el('th',h)));head.append(tr);t.append(head);let body=el('tbody');rows.forEach(row=>{let tr=el('tr');row.forEach(v=>tr.append(el('td',v)));body.append(tr);});t.append(body);}
function renderExperiment(r, d) {
  $('#analysis-panel').hidden = false;
  $('#pdf-report').disabled = false;
  $('#stale-notice').hidden = true;
  experimentResult = r;
  experimentConfig = structuredClone(d);
  output = r.ciphertext;
  $('#experiment-results').hidden = false;
  $('#enc-ms').textContent = r.encrypt_ms.toFixed(3) + ' ms';
  $('#dec-ms').textContent = r.decrypt_ms.toFixed(3) + ' ms';
  $('#verification').textContent = r.verified ? 'Match ✓' : 'Mismatch';
  $('#ciphertext').textContent = output;
  $('#hash-line').textContent = 'Original / recovered SHA-256: ' + r.sha256;
  $('#experiment-warnings').hidden = !r.warnings.length;
  $('#experiment-warnings').textContent = r.warnings.join(' ');
  const entries = ['Plaintext', 'Vigenere stage', 'Final ciphertext']
    .filter(key => r.statistics[key]).map(key => [key, r.statistics[key]]);
  const maximum = Math.max(1, ...entries.flatMap(([, s]) => s.frequencies));
  const chart = $('#frequency-chart');
  chart.replaceChildren();
  $('#studio-legend').replaceChildren();
  entries.forEach(([label], j) => {
    $('#studio-legend').append(el('span', `${j + 1}. ${label}`));
  });
  chart.setAttribute('aria-label', `ASCII letter counts for ${entries.map(([label]) => label).join(', ')}. Summary metrics follow in the table.`);
  for (let i = 0; i < 26; i++) {
    const group = el('div', undefined, 'frequency-group');
    entries.forEach(([label, s], j) => {
      const bar = el('span', undefined, 'series-' + j);
      bar.style.height = s.frequencies[i] / maximum * 85 + '%';
      bar.style.width = 100 / entries.length + '%';
      bar.title = `${j + 1}. ${label} ${String.fromCharCode(65 + i)}: ${s.frequencies[i]}`;
      group.append(bar);
    });
    group.append(el('b', String.fromCharCode(65 + i)));
    chart.append(group);
  }
  table('#statistics-table', ['Representation', 'Letters', 'Entropy (bits / letter)', 'Index of coincidence'],
    entries.map(([key, s]) => [key, s.letters, s.entropy.toFixed(5), s.ic.toFixed(5)]));
  const ng = $('#ngrams');
  ng.replaceChildren();
  const repeats = r.statistics['Final ciphertext'].repeated_trigrams;
  repeats.forEach(item => ng.append(el('span', `${item.sequence} × ${item.count}`, 'chip')));
  if (!repeats.length) ng.append(el('p', 'No repeated trigrams in the ASCII-letter stream.', 'small muted'));
  const a = r.avalanche;
  $('#avalanche').textContent = a.input_changed
    ? `${a.changed_characters} output characters changed; ${a.changed_bits} bits changed (${a.bit_percent.toFixed(3)}% of UTF-8 bits).`
    : 'No ASCII letter to change.';
  $('#periodicity').textContent = r.statistics['Final ciphertext'].periodicity
    .map(item => `Lag ${item.lag}: ${(item.matches * 100).toFixed(2)}%`).join(' · ');
  $('#visualizer-panel').hidden = !r.visualizer;
  if (r.visualizer) {
    $('#intermediate').textContent = r.visualizer.intermediate;
    const matrix = el('table'), header = el('tr');
    r.visualizer.headers.forEach(value => header.append(el('th', value)));
    matrix.append(header);
    r.visualizer.matrix.forEach(row => {
      const tr = el('tr');
      row.forEach(c => tr.append(el('td', c === ' ' ? '·' : c === '\n' ? '↵' : c === '\t' ? '⇥' : c)));
      matrix.append(tr);
    });
    $('#matrix').replaceChildren(matrix);
    $('#column-order').textContent = 'Read columns (1-based): ' + r.visualizer.order.join(' → ')
      + (r.visualizer.preview_truncated ? ' · Preview truncated.' : '');
  }
}
$('#encrypt').addEventListener('click',e=>busy(e.currentTarget,async()=>{let d={...getConfig(),text:$('#plaintext').value};renderExperiment(await api('/api/experiment',d),d);}));
$('#decrypt').addEventListener('click',e=>busy(e.currentTarget,async()=>{let r=await api('/api/experiment',{...getConfig(),text:$('#plaintext').value,operation:'decrypt'});output=r.recovered;$('#stale-notice').hidden=true;$('#experiment-warnings').hidden=true;$('#analysis-panel').hidden=true;$('#visualizer-panel').hidden=true;$('#pdf-report').disabled=true;$('#ciphertext').textContent=output;$('#experiment-results').hidden=false;$('#enc-ms').textContent='—';$('#dec-ms').textContent=r.decrypt_ms.toFixed(3)+' ms';$('#verification').textContent='Unverified';$('#hash-line').textContent='Decryption alone cannot verify keys without a trusted reference. Result is shown above.';experimentResult=null;notify('Decrypted. Output is unverified without an original reference hash.');}));
$('#download-output').onclick=()=>download(output,'cipherx-output.txt');$('#use-output').onclick=()=>{$('#plaintext').value=output;markStale();notify('Output copied into input. Select decrypt to reverse it.');};
$('#pdf-report').addEventListener('click',e=>busy(e.currentTarget,async()=>{if(!experimentResult)throw Error('Encrypt and analyze a text first.');download(await api('/api/report',experimentConfig),'CIPHER-X-report.pdf');notify('Report generated. Keys and plaintext are excluded.');}));
async function textFile(operation){const f=$('#text-file').files[0];if(!f)throw Error('Choose a UTF-8 file first.');let d=getConfig(),form=new FormData();form.append('file',f);form.append('mode',d.mode);form.append('keys',JSON.stringify(d.keys));form.append('operation',operation);const r=await api('/api/file',form,true);output=r.output;$('#plaintext').value=output;markStale();$('#file-times').textContent=`Read/decode ${r.read_decode_ms.toFixed(3)} ms · Algorithm ${r.algorithm_ms.toFixed(3)} ms · Encode ${r.encode_ms.toFixed(3)} ms · Total processing ${r.total_processing_ms.toFixed(3)} ms. Input SHA-256: ${r.sha256}; output SHA-256: ${r.output_sha256}. Transport excluded.`;download(output,operation==='encrypt'?'cipherx-encrypted.txt':'cipherx-recovered.txt');notify('File processed and downloaded. Result also loaded into the text input.');}
$('#encrypt-file').addEventListener('click',e=>busy(e.currentTarget,()=>textFile('encrypt')));$('#decrypt-file').addEventListener('click',e=>busy(e.currentTarget,()=>textFile('decrypt')));
function renderCart(){const target=$('#cart-items');target.replaceChildren();if(!cart.length)target.append(el('p','Your next experiment starts with a product.','muted'));cart.forEach(item=>{let row=el('div',undefined,'cart-row');row.append(el('span',`${item.name} × ${item.qty}`));let b=el('button','Remove');b.onclick=()=>{cart=cart.filter(x=>x.id!==item.id);renderCart();};row.append(b);target.append(row);});$('#cart-total').textContent='Rs '+cart.reduce((n,x)=>n+x.qty*x.price,0).toLocaleString();}
$$('.add').forEach(b=>b.onclick=()=>{const id=Number(b.dataset.id);let item=cart.find(x=>x.id===id);if(item){if(item.qty>=20){notify('Maximum quantity is 20.');return;}item.qty++;}else cart.push({id,name:b.dataset.name,price:Number(b.dataset.price),qty:1});renderCart();notify('Added to your demo cart.');});
$('#checkout').addEventListener('click',e=>busy(e.currentTarget,async()=>{if(!$('#checkout-form').reportValidity())return;const customer=Object.fromEntries(['name','email','phone','address','city','postal_code','country'].map(k=>[k,$('#customer-'+k).value]));const payment={method:$('#payment-method').value,provider:$('#wallet-provider').value,transaction_id:$('#wallet-reference').value,sender_name:$('#wallet-sender').value,cardholder:$('#cardholder').value,card_number:$('#card-number').value,expiry:$('#card-expiry').value,cvv:$('#card-cvv').value};const attachment=$('#order-receipt').files[0];let receipt=null;if(attachment){if(attachment.size>1048576)throw Error('Receipt must be at most 1 MB.');receipt={filename:attachment.name,data:await fileBase64(attachment)};}const r=await api('/api/v3/orders',{customer,payment,receipt,delivery_method:$('#delivery-method').value,items:cart.map(({id,qty})=>({id,qty})),note:$('#order-note').value});const target=$('#order-confirm');target.replaceChildren(el('strong',`Order CX-${r.id} encrypted & saved.`),el('p',`${r.encrypt_ms.toFixed(3)} ms · Rs ${r.total.toLocaleString()} · ${r.mode}`),el('p','Open /secure to authenticate and recover this AES-GCM order. Server keys are managed automatically.'));if(r.payment_status==='pending_verification')target.append(el('p','Online wallet payment: PENDING VERIFICATION. Receipt submission does not confirm payment.'));if(r.receipt_attached)target.append(el('p','Receipt encrypted in the payment compartment. Review in the secure workspace.'));if(r.warnings?.length)target.append(el('p',r.warnings.join(' / ')));const modernLink=el('a','Open secure workspace →');modernLink.href='/secure';target.append(modernLink);target.hidden=false;$('#order-receipt').value='';cart=[];renderCart();}));
async function loadStatus(){const r=await api('/api/status');configured=r.configured;$('#shop-mode').value=r.order_mode;$('#auth-panel').hidden=r.admin;$('#vault-content').hidden=!r.admin;$('#auth-title').textContent=configured?'Administrator sign in':'Set up your local administrator';$('#auth-description').textContent=configured?'Enter your administrator password. New order keys are managed automatically on the server.':'First run: choose a password of at least 12 characters. Only its password hash is saved.';if(r.admin)await loadOrders();}
$('#sign-in').addEventListener('click',e=>busy(e.currentTarget,async()=>{await api(configured?'/api/login':'/api/setup',{password:$('#admin-password').value});$('#admin-password').value='';await loadStatus();}));$('#sign-out').onclick=async()=>{try{await api('/api/logout',{});await loadStatus();}catch(e){notify(e.message);}};$('#save-shop-mode').addEventListener('click', e => busy(e.currentTarget, async () => { await api('/api/order-settings', {mode: $('#shop-mode').value}); notify('Shop mode saved for new orders.'); }));
$('#refresh-orders').onclick=()=>loadOrders().catch(e=>notify(e.message));
async function loadOrders(){const r=await api('/api/orders');const target=$('#orders');target.replaceChildren();$('#decrypted-order').hidden=true;if(!r.orders.length)target.append(el('p','No records yet. Place a fictional order in the storefront.','muted'));r.orders.forEach(o=>{const box=el('article',undefined,'order-card');box.append(el('h3',`CX-${o.id} · Rs ${o.total.toLocaleString()}`),el('p',o.created+' · '+o.mode,'meta'),el('pre',o.ciphertext));const b=el('button',o.legacy ? 'Recover legacy record with studio keys →' : 'Authenticate & recover order →','secondary');b.onclick=()=>busy(b,async()=>{const r=await api(`/api/orders/${o.id}/decrypt`,getConfig());$('#decrypted-order').replaceChildren(el('h2',`CX-${o.id} / Verified recovery ✓`),el('p',`${r.authenticated ? 'Record authenticated and keyed reference matches' : 'Legacy SHA-256 reference matches (not authenticated)'} · ${r.decrypt_ms.toFixed(3)} ms`),el('pre',JSON.stringify(r.payload,null,2)));if(r.payload.payment?.method==='online_wallet')renderPaymentReview(o.id,r);if(r.payload.receipt_attached){const rb=el('button','Decrypt attached receipt / photo','primary');rb.onclick=()=>busy(rb,async()=>{const photo=await api(`/api/orders/${o.id}/receipt/decrypt`,{});const panel=el('div');if(photo.image_preview){const img=el('img');img.src=photo.image_preview;img.alt='Decrypted order receipt';img.style.maxWidth='100%';panel.append(img);}panel.append(el('p',`Exact photo recovery verified · ${photo.decrypt_ms.toFixed(3)} ms. Receipt content still requires manual payment review.`));const save=el('button','Download original photo','secondary');save.onclick=()=>download(Uint8Array.from(atob(photo.data),c=>c.charCodeAt(0)),photo.filename,'application/octet-stream');panel.append(save);rb.replaceWith(panel);});$('#decrypted-order').append(rb);}$('#decrypted-order').hidden=false;$('#decrypted-order').scrollIntoView({behavior:'smooth',block:'center'});});box.append(b);target.append(box);});}
async function runBenchmark(full){const r=await api('/api/benchmark',{...getConfig(),full});benchRows=r.rows;table('#benchmark-table',['Mode','Size (bytes)','Runs','Enc mean ms','Dec mean ms','Enc median ms','Dec median ms'],r.rows.map(x=>[x.mode,x.bytes,x.repeats,x.encrypt_mean_ms.toFixed(3),x.decrypt_mean_ms.toFixed(3),x.encrypt_median_ms.toFixed(3),x.decrypt_median_ms.toFixed(3)]));$('#benchmark-method').textContent=r.method;$('#benchmark-csv').disabled=false;}
$('#quick-benchmark').addEventListener('click',e=>busy(e.currentTarget,()=>runBenchmark(false)));$('#full-benchmark').addEventListener('click',e=>busy(e.currentTarget,()=>runBenchmark(true)));$('#benchmark-csv').onclick=()=>{if(!benchRows.length)return;const headers=Object.keys(benchRows[0]);download([headers.join(','),...benchRows.map(r=>headers.map(h=>r[h]).join(','))].join('\n'),'cipherx-benchmarks.csv','text/csv');};
$('#payment-method').onchange=()=>{const card=$('#payment-method').value==='demo_card';$('#card-fields').hidden=!card;$('#card-fields').disabled=!card;const wallet=$('#payment-method').value==='online_wallet';$('#wallet-fields').hidden=!wallet;$('#wallet-fields').disabled=!wallet;$('#order-receipt').required=wallet;$('#receipt-label').textContent=wallet?'Payment receipt (required for online wallet)':'Payment receipt / order photo (optional)';};
let latestPhotoContainer=null;
async function fileBase64(file){const raw=new Uint8Array(await file.arrayBuffer());let binary='';for(let i=0;i<raw.length;i+=8192)binary+=String.fromCharCode(...raw.subarray(i,i+8192));return btoa(binary);}
$('#photo-mode').onchange=()=>{const dec=$('#photo-mode').value==='decrypt';$('#photo-encrypt-pane').hidden=dec;$('#photo-decrypt-pane').hidden=!dec;$('#photo-preview-title').textContent=dec?'Decrypted photo':'Original photo';$('#image-preview').hidden=true;$('#byte-status').textContent='';};
async function byteLab(operation,useLatest=false){const f=operation==='encrypt'?$('#byte-file').files[0]:(useLatest?latestPhotoContainer:$('#decrypt-photo-file').files[0]);if(!f)throw Error('Choose a file first.');const form=new FormData();form.append('file',f);form.append('keys',JSON.stringify(getConfig().keys));form.append('operation',operation);const r=await api('/api/bytes',form,true);$('#image-preview').hidden=!r.image_preview;if(r.image_preview)$('#image-preview').src=r.image_preview;if(operation==='encrypt'){latestPhotoContainer=new File([r.container],'encrypted.cxbytes',{type:'application/json'});$('#decrypt-latest').disabled=false;download(r.container,'encrypted.cxbytes','application/json');$('#byte-preview').src=r.preview;$('#byte-preview').hidden=false;$('#byte-status').textContent='Encrypted container downloaded. Select Decrypt photo mode to recover it. Original SHA-256: '+r.sha256;}else{const raw=Uint8Array.from(atob(r.data),c=>c.charCodeAt(0));download(raw,r.filename,'application/octet-stream');$('#byte-status').textContent='Exact recovery verified. Original filename restored. SHA-256: '+r.sha256;}$('#byte-status').textContent+=' · '+r.processing_ms.toFixed(3)+' ms total processing · '+r.algorithm_ms.toFixed(3)+' ms cipher operation.';}
$('#decrypt-latest').onclick=e=>busy(e.currentTarget,()=>byteLab('decrypt',true));
$('#encrypt-bytes').addEventListener('click',e=>busy(e.currentTarget,()=>byteLab('encrypt')));$('#decrypt-bytes').addEventListener('click',e=>busy(e.currentTarget,()=>byteLab('decrypt')));
go(location.hash.slice(1)||'overview');

$('#verify-files').addEventListener('click', event => busy(event.currentTarget, async () => {
  const original = $('#verify-original').files[0], recovered = $('#verify-recovered').files[0];
  if (!original || !recovered) throw Error('Choose both the original and recovered files.');
  const data = new FormData();
  data.append('original', original); data.append('recovered', recovered);
  const result = await api('/api/verify-files', data, true);
  $('#file-verification').textContent = result.verified
    ? '✓ Exact byte-for-byte recovery verified. SHA-256: ' + result.original_sha256
    : '× Files differ. Check the mode, keys, and input file. Original SHA-256: ' + result.original_sha256 + '; recovered: ' + result.recovered_sha256;
}));

function renderPaymentReview(oid,result){
 const panel=el('div',undefined,'panel');panel.append(el('h3','Wallet payment review'));
 const payment=result.payload.payment;
 panel.append(el('p',`${payment.provider} · Reference ${payment.transaction_id} · Amount Rs ${result.payload.total.toLocaleString()}`));
 if(result.payment_review){panel.append(el('strong','Demo review: '+result.payment_review.decision.toUpperCase()),el('p',result.payment_review.note),el('p',result.payment_review.created));}
 else {
  panel.append(el('strong','PENDING VERIFICATION'),el('p','Decrypt the receipt, then check recipient, reference and amount against the merchant transaction record. This training app does not contact JazzCash or Easypaisa.'));
  const note=el('textarea');note.maxLength=300;note.placeholder='Review note (required): fictional merchant record checked / mismatch found';
  const label=el('label');const checked=el('input');checked.type='checkbox';label.append(checked,document.createTextNode(' I checked the merchant record, recipient, reference and amount (simulated in this demo).'));
  panel.append(note,label);
  ['approved','rejected'].forEach(decision=>{const b=el('button',decision==='approved'?'Approve demo wallet payment':'Reject demo wallet payment','secondary');b.onclick=()=>busy(b,async()=>{await api(`/api/orders/${oid}/payment-review`,{decision,note:note.value,checked_merchant_record:checked.checked});panel.replaceChildren(el('h3','Demo payment review: '+decision.toUpperCase()),el('p',note.value));});panel.append(b);});
 }
 $('#decrypted-order').append(panel);
}
