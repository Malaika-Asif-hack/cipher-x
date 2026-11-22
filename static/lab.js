/* Guided experiments. Timing is measured on the server; replay is teaching only. */
'use strict';
let learningRun = null;
let replayStep = 0;
let replayTimer = null;

function percentageMeter(value, label, detail, tone = 'mint') {
  const bounded = Math.max(0, Math.min(100, value));
  const card = el('div', undefined, `percentage-card ${tone}`);
  const graphic = el('div', undefined, 'ring-meter');
  graphic.setAttribute('role', 'meter');
  graphic.setAttribute('aria-label', label);
  graphic.setAttribute('aria-valuemin', '0');
  graphic.setAttribute('aria-valuemax', '100');
  graphic.setAttribute('aria-valuenow', bounded.toFixed(1));
  graphic.setAttribute('aria-valuetext', `${bounded.toFixed(1)} percent. ${detail}`);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 120 120');
  svg.setAttribute('aria-hidden', 'true');
  for (const name of ['ring-track', 'ring-fill']) {
    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    for (const [key, value] of Object.entries({cx: 60, cy: 60, r: 49, pathLength: 100})) {
      circle.setAttribute(key, value);
    }
    circle.setAttribute('class', name);
    if (name === 'ring-fill') { circle.setAttribute('stroke-dasharray', `${bounded} 100`); if (bounded === 0) circle.setAttribute('visibility', 'hidden'); }
    svg.append(circle);
  }
  const number = el('strong', undefined, 'ring-number');
  number.append(document.createTextNode(bounded.toFixed(bounded % 1 ? 1 : 0)), el('small', '%'));
  graphic.append(svg, number);
  const text = el('div', undefined, 'meter-description');
  text.append(el('h3', label), el('p', detail));
  card.append(graphic, text);
  return card;
}

function linearMeter(value, label) {
  const box = el('div', undefined, 'linear-meter');
  const text = el('div', undefined, 'linear-label');
  text.append(el('span', label), el('strong', value.toFixed(1) + '%'));
  const track = el('div', undefined, 'linear-track');
  track.setAttribute('role', 'meter');
  track.setAttribute('aria-label', label);
  track.setAttribute('aria-valuemin', '0');
  track.setAttribute('aria-valuemax', '100');
  track.setAttribute('aria-valuenow', value.toFixed(1));
  const fill = el('span');
  fill.style.width = Math.max(0, Math.min(100, value)) + '%';
  track.append(fill);
  box.append(text, track);
  return box;
}

function stopReplay() {
  clearInterval(replayTimer);
  replayTimer = null;
  $('#replay-auto').textContent = 'Auto replay';
}

function selectLab(name) {
  stopReplay();
  $$('[data-lab]').forEach(button => {
    const selected = button.dataset.lab === name;
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
  });
  $$('.lab-pane').forEach(pane => pane.hidden = pane.id !== 'lab-' + name);
}

$$('[data-lab]').forEach(button => {
  button.addEventListener('click', () => selectLab(button.dataset.lab));
  button.addEventListener('keydown', event => {
    const buttons = $$('[data-lab]');
    let i = buttons.indexOf(button);
    if (event.key === 'ArrowRight') i = (i + 1) % buttons.length;
    else if (event.key === 'ArrowLeft') i = (i - 1 + buttons.length) % buttons.length;
    else if (event.key === 'Home') i = 0;
    else if (event.key === 'End') i = buttons.length - 1;
    else return;
    event.preventDefault();
    selectLab(buttons[i].dataset.lab);
    buttons[i].focus();
  });
});

$('#explain-frequency').addEventListener('click', () => {
  const open = $('#frequency-explainer').hidden;
  $('#frequency-explainer').hidden = !open;
  $('#explain-frequency').setAttribute('aria-expanded', String(open));
});

function renderReplay() {
  if (!learningRun) return;
  const run = learningRun;
  const total = run.key_length + 3;
  const last = total - 1;
  const content = $('#replay-content');
  content.replaceChildren();
  const progress = 100 * replayStep / last;
  $('#replay-progress').style.width = progress + '%';
  $('.replay-track').setAttribute('aria-valuenow', progress.toFixed(1));
  $('#replay-counter').textContent = `STEP ${replayStep + 1} OF ${total}`;
  $('#replay-prev').disabled = replayStep === 0;
  $('#replay-next').disabled = replayStep === last;
  const slots = $('#key-slots');
  slots.replaceChildren();
  [...run.key].forEach((letter, i) => {
    const revealed = replayStep >= i + 2;
    const slot = el('span', revealed ? letter : '?', 'key-slot' + (revealed ? ' revealed' : ''));
    slot.setAttribute('aria-label', `Key position ${i + 1}: ${revealed ? letter : 'not yet revealed'}`);
    slots.append(slot);
  });
  if (replayStep === 0) {
    $('#replay-title').textContent = '1. Start with the encrypted message';
    $('#replay-explanation').textContent = `The attacker receives this ciphertext and is told the key has ${run.key_length} letters. It does not receive the original text or secret key.`;
    content.append(el('pre', run.ciphertext));
  } else if (replayStep === 1) {
    $('#replay-title').textContent = '2. Collect letters encrypted by the same key position';
    $('#replay-explanation').textContent = `Ignore spaces and punctuation. Split the letter stream into ${run.key_length} groups, one for each repeating key position. Each group has its own fixed shift.`;
    const groups = el('div', undefined, 'group-list');
    run.steps.forEach(step => {
      const row = el('div', undefined, 'letter-group');
      row.append(el('span', 'GROUP ' + step.position), el('code', step.group_preview), el('small', step.letters + ' letters'));
      groups.append(row);
    });
    content.append(groups);
  } else if (replayStep < last) {
    const step = run.steps[replayStep - 2];
    $('#replay-title').textContent = `${replayStep + 1}. Find a candidate for key letter ${step.position}`;
    $('#replay-explanation').textContent = `Try every letter A–Z for this group. Lower chi-square means its letter counts are closer to typical English. The best candidate here is ${step.selected}. Scores are not confidence percentages.`;
    const wrap = el('div', undefined, 'table-wrap');
    const tableElement = el('table');
    const head = el('thead');
    const hrow = el('tr');
    ['Rank', 'Key letter', 'Chi-square ↓', 'Recovered group preview'].forEach(text => hrow.append(el('th', text)));
    head.append(hrow);
    const body = el('tbody');
    step.candidates.forEach((candidate, index) => {
      const row = el('tr', undefined, index === 0 ? 'best-candidate' : '');
      [index === 0 ? '① BEST CLUE' : String(index + 1), candidate.key_letter, candidate.score.toFixed(2), candidate.preview].forEach(text => row.append(el('td', text)));
      body.append(row);
    });
    tableElement.append(head, body);
    wrap.append(tableElement);
    content.append(wrap);
  } else {
    $('#replay-title').textContent = 'Final step. Assemble the candidate key and test the answer';
    $('#replay-explanation').textContent = 'The attacker combines its best letter guesses. Only now does the evaluator compare the recovered message and candidate key with the hidden answer.';
    const answer = el('div', undefined, 'key-answer');
    answer.append(el('span', 'CANDIDATE KEY'), el('strong', run.key), el('span', 'ACTUAL KEY / REVEALED AFTER ATTEMPT'), el('strong', run.actual_key));
    content.append(answer, el('p', run.exact ? 'This attempt recovered the complete original message.' : 'This attempt did not fully recover the original. Some letter guesses were wrong. More text can help, but success is not guaranteed.', 'replay-conclusion'));
  }
  if (replayStep === last) stopReplay();
}

function showLearningResult(run) {
  learningRun = run;
  replayStep = 0;
  stopReplay();
  $('#learn-empty').hidden = true;
  $('#learning-results').hidden = false;
  $('#learn-outcome').textContent = run.exact ? 'The complete message was recovered.' : 'A partial recovery. A useful lesson.';
  $('#exact-result').textContent = run.exact ? '✓ Exact match' : '× Not an exact match';
  $('#exact-result').classList.toggle('partial', !run.exact);
  $('#character-meter').replaceChildren(percentageMeter(run.accuracy, 'Characters recovered', 'Includes spaces and punctuation.', 'mint'));
  $('#letter-meter').replaceChildren(percentageMeter(run.letter_accuracy, 'Letters recovered', 'ASCII letters only; excludes easy punctuation matches.', 'violet'));
  $('#learn-time').textContent = run.attack_ms.toFixed(2) + ' ms';
  $('#tested-shifts').textContent = `${run.attempts} shifts tested · ${run.key_length} key positions`;
  const diff = $('#recovered-diff');
  const originalCharacters = [...run.original];
  diff.replaceChildren();
  [...run.recovered].forEach((character, i) => {
    const correct = character === originalCharacters[i];
    const span = el('span', character, correct ? 'correct-char' : 'wrong-char');
    span.title = correct ? 'Correct character' : 'Different character';
    diff.append(span);
  });
  $('#learn-original').textContent = run.original;
  $('#original-panel').hidden = true;
  $('#toggle-original').textContent = 'Show original message';
  $('#toggle-original').setAttribute('aria-expanded', 'false');
  $('#recovery-count').textContent = `${run.matches} of ${run.characters} characters recovered exactly. The evaluator uses the original for this check; the attacker does not.`;
  $('#learn-assumptions').textContent = run.assumptions;
  renderReplay();
}

$('#start-attack').addEventListener('click', event => busy(event.currentTarget, async () => {
  stopReplay();
  // Clear old results before a new attempt. No fabricated loading percentage.
  $('#learning-results').hidden = true;
  $('#learn-empty').hidden = true;
  const sample = $('#attack-sample').value;
  const length = Number($('#attack-length').value);
  $('#attack-sample').disabled = $('#attack-length').disabled = true;
  try {
    showLearningResult(await api('/api/attack-demo', {sample, length}));
  } catch (error) {
    $('#learn-empty').hidden = false;
    throw error;
  } finally {
    $('#attack-sample').disabled = $('#attack-length').disabled = false;
  }
}));

for (const selector of ['#attack-sample', '#attack-length']) {
  $(selector).addEventListener('change', () => {
    stopReplay();
    learningRun = null;
    $('#learning-results').hidden = true;
    $('#learn-empty').hidden = false;
  });
}
$('#replay-prev').onclick = () => { stopReplay(); replayStep = Math.max(0, replayStep - 1); renderReplay(); };
$('#replay-next').onclick = () => { stopReplay(); replayStep = Math.min(learningRun.key_length + 2, replayStep + 1); renderReplay(); };
$('#replay-auto').onclick = () => {
  if (replayTimer) { stopReplay(); return; }
  if (!learningRun) return;
  if (replayStep === learningRun.key_length + 2) replayStep = 0;
  renderReplay();
  $('#replay-auto').textContent = 'Pause replay';
  replayTimer = setInterval(() => { replayStep++; renderReplay(); }, 1800);
};
new MutationObserver(() => { if ($('#attacks').hidden) stopReplay(); }).observe($('#attacks'), {attributes: true, attributeFilter: ['hidden']});
$('#toggle-original').onclick = () => {
  const show = $('#original-panel').hidden;
  $('#original-panel').hidden = !show;
  $('#toggle-original').setAttribute('aria-expanded', String(show));
  $('#toggle-original').textContent = show ? 'Hide original message' : 'Show original message';
};

$('#run-patterns').addEventListener('click', event => busy(event.currentTarget, async () => {
  const text = 'The campus research team compares classical encryption using fictional orders. Each letter is counted before and after the characters are rearranged. The message changes its order but keeps the same letters. ';
  const run = await api('/api/experiment', {text, mode: 'hybrid', keys: {vigenere: 'LEMON', columnar: 'ZEBRAS'}});
  const before = run.statistics['Vigenere stage'].frequencies;
  const after = run.statistics['Final ciphertext'].frequencies;
  const source = run.visualizer.intermediate;
  const unchanged = before.filter((count, i) => count === after[i]).length;
  const positionChanges = [...source].filter((c, i) => c !== run.ciphertext[i]).length;
  $('#pattern-results').hidden = false;
  $('#preservation-meter').replaceChildren(percentageMeter(100 * unchanged / 26, 'Letter counts preserved', `${unchanged} of 26 A–Z counts are unchanged.`, 'mint'));
  $('#position-meter').replaceChildren(percentageMeter(100 * positionChanges / source.length, 'Output positions changed', 'Characters at these positions differ. Equal characters can hide a move.', 'violet'));
  const maximum = Math.max(1, ...before, ...after);
  const chart = $('#pattern-chart');
  chart.replaceChildren();
  const rows = [];
  for (let i = 0; i < 26; i++) {
    const column = el('div', undefined, 'pattern-column');
    [before[i], after[i]].forEach((value, series) => {
      const bar = el('span', undefined, 'pattern-series-' + series);
      bar.style.height = value / maximum * 150 + 'px';
      bar.title = `${String.fromCharCode(65 + i)}: ${value} (${series === 0 ? 'before' : 'after'})`;
      column.append(bar);
    });
    column.append(el('b', String.fromCharCode(65 + i)));
    chart.append(column);
    rows.push([String.fromCharCode(65 + i), before[i], after[i]]);
  }
  table('#pattern-table', ['Letter', '① Vigenère', '② Hybrid'], rows);
  chart.setAttribute('aria-label', `All ${unchanged} of 26 letter counts match before and after transposition. A table of exact counts follows.`);
  $('#pattern-before').textContent = source;
  $('#pattern-after').textContent = run.ciphertext;
}));

$('#run-attacks').addEventListener('click', event => busy(event.currentTarget, async () => {
  const result = await api('/api/attacks', {budget: Number($('#attack-budget').value)});
  const names = {vigenere: 'Vigenère only', columnar: 'Columnar only', hybrid: 'Hybrid', double: 'Double hybrid'};
  const target = $('#comparison-cards');
  target.replaceChildren();
  result.rows.forEach((row, index) => {
    const card = el('article', undefined, 'comparison-card');
    card.append(el('span', `MODE 0${index + 1}`, 'eyebrow'), el('h3', names[row.mode]));
    card.append(percentageMeter(row.success_rate, 'Messages fully recovered', `${row.successes} of ${row.cases} evaluated cases.`, index % 2 ? 'violet' : 'mint'));
    card.append(linearMeter(row.accuracy, 'Character recovery'), linearMeter(row.coverage, 'Search coverage'));
    const footer = el('div', undefined, 'comparison-footer');
    footer.append(el('p', `${row.attack_ms.toFixed(2)} ms / attempt`), el('p', `${row.ambiguous_rate.toFixed(1)}% inconclusive`, 'ambiguity'), el('p', `${row.attempts} of ${row.search_space} key configurations tried`, 'small muted'));
    card.append(footer);
    target.append(card);
  });
  table('#attack-table', ['Mode', 'Exact recovery', 'Characters', 'Inconclusive', 'Mean ms', 'Coverage', 'Random key baseline*', 'Cases'], result.rows.map(row => [names[row.mode], row.success_rate.toFixed(1) + '%', row.accuracy.toFixed(1) + '%', row.ambiguous_rate.toFixed(1) + '%', row.attack_ms.toFixed(3), row.coverage.toFixed(1) + '%', row.baseline.toFixed(1) + '%', row.cases]));
  $('#attack-method').textContent = result.method + ' *The baseline is the probability of randomly choosing the exact key configuration, not a comparable plaintext-recovery or security score.';
}));
