// Feature atlas on the classical page: filter chips, entrance of the cards, and "draw only what is on screen".
// It touches class names and the hidden attribute only: no inline styles, no HTML strings, no storage, no network.
(function () {
  'use strict';
  var panel = document.getElementById('feature-atlas');
  if (!panel) return;
  var cards = Array.prototype.slice.call(panel.querySelectorAll('.fa-card'));
  var chips = Array.prototype.slice.call(panel.querySelectorAll('.fa-chip'));
  var count = panel.querySelector('.fa-count');
  var calm = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  panel.classList.add('fa-ready');

  // A card appears once (fa-seen) and its drawing runs only while it is visible (fa-live).
  if ('IntersectionObserver' in window && !calm) {
    var watcher = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) entry.target.classList.add('fa-seen');
        entry.target.classList.toggle('fa-live', entry.isIntersecting);
      });
    }, { threshold: 0.12 });
    cards.forEach(function (card) { watcher.observe(card); });
  } else {
    cards.forEach(function (card) { card.classList.add('fa-seen', 'fa-live'); });
  }

  function apply(filter) {
    var shown = 0;
    cards.forEach(function (card) {
      var match = filter === 'all' || card.getAttribute('data-fa-group') === filter;
      card.hidden = !match;
      card.classList.remove('fa-pop');
      if (match) {
        shown += 1;
        if (!calm) {
          void card.offsetWidth; // restart the little entrance animation
          card.classList.add('fa-pop');
        }
      }
    });
    chips.forEach(function (chip) {
      chip.setAttribute('aria-pressed', chip.getAttribute('data-filter') === filter ? 'true' : 'false');
    });
    count.textContent = filter === 'all'
      ? 'Showing all ' + shown + ' features'
      : 'Showing ' + shown + ' of ' + cards.length + ' features';
  }

  chips.forEach(function (chip) {
    chip.addEventListener('click', function () { apply(chip.getAttribute('data-filter')); });
  });
})();
