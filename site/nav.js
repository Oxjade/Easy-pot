// Navigation bar: shrinks into a floating pill once you scroll, gets out of the way while you
// read down the page and comes back as soon as you scroll up, highlights the section you're in,
// and opens as a dropdown menu on small screens.
(function () {
  var nav = document.getElementById('nav');
  if (!nav) return;
  var toggle = nav.querySelector('.nav-toggle');
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var lastY = window.scrollY;
  var ticking = false;
  var holdUntil = 0; // after a nav link is clicked, keep the bar in view while the page scrolls there

  function isOpen() { return nav.classList.contains('is-open'); }

  function onScroll() {
    var y = Math.max(0, window.scrollY);
    nav.classList.toggle('is-compact', y > 24);
    if (!isOpen() && !reduceMotion && Date.now() > holdUntil) {
      if (y > 560 && y > lastY + 6) nav.classList.add('is-hidden');
      else if (y < lastY - 6 || y <= 560) nav.classList.remove('is-hidden');
    }
    lastY = y;
    ticking = false;
  }
  window.addEventListener('scroll', function () {
    if (!ticking) { ticking = true; window.requestAnimationFrame(onScroll); }
  }, { passive: true });
  onScroll();

  // Keyboard users tabbing into a hidden bar get it back.
  nav.addEventListener('focusin', function () { nav.classList.remove('is-hidden'); });

  function setOpen(open) {
    nav.classList.toggle('is-open', open);
    if (open) nav.classList.remove('is-hidden');
    if (toggle) {
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    }
  }
  if (toggle) toggle.addEventListener('click', function () { setOpen(!isOpen()); });
  Array.prototype.forEach.call(nav.querySelectorAll('.nav-links a'), function (a) {
    a.addEventListener('click', function () { holdUntil = Date.now() + 1500; nav.classList.remove('is-hidden'); setOpen(false); });
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && isOpen()) { setOpen(false); if (toggle) toggle.focus(); }
  });
  document.addEventListener('click', function (e) {
    if (isOpen() && !nav.contains(e.target)) setOpen(false);
  });
  window.addEventListener('resize', function () { if (window.innerWidth > 860 && isOpen()) setOpen(false); });

  // Highlight the link for the section on screen (links to sections on this page only).
  var links = Array.prototype.filter.call(nav.querySelectorAll('.nav-links a'), function (a) {
    return (a.getAttribute('href') || '').charAt(0) === '#';
  });
  var sections = links.map(function (a) { return document.getElementById(a.getAttribute('href').slice(1)); }).filter(Boolean);
  if ('IntersectionObserver' in window && sections.length) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        links.forEach(function (a) { a.classList.toggle('is-active', a.getAttribute('href') === '#' + e.target.id); });
      });
    }, { rootMargin: '-45% 0px -50% 0px' });
    sections.forEach(function (s) { io.observe(s); });
    window.addEventListener('scroll', function () {
      if (window.scrollY < 200) links.forEach(function (a) { a.classList.remove('is-active'); });
    }, { passive: true });
  }
})();
