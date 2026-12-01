/* Public pages: the small behaviour of Mercury Ward V1, without inline script (CSP).
   The pages work without it: content is only hidden for the reveal animation once
   this script has marked the page with the "js" class. */
(function () {
  "use strict";
  document.documentElement.classList.add("js");

  // Sections fade in as they scroll into view (V1). Without IntersectionObserver,
  // or with reduced motion, everything is shown at once.
  function showAll(els) {
    els.forEach(function (el) { el.classList.add("in"); });
  }

  function reveal() {
    var els = Array.prototype.slice.call(document.querySelectorAll(".reveal"));
    var reduced = window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!("IntersectionObserver" in window) || reduced) {
      showAll(els);
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add("in");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -40px 0px" });
    els.forEach(function (el) { io.observe(el); });
  }

  // The check form: one press only, and the button says what is happening.
  function guardForm() {
    var form = document.querySelector("form.scanner");
    if (!form) { return; }
    var button = form.querySelector("button[type=submit]");
    if (!button) { return; }
    var label = button.textContent;
    form.addEventListener("submit", function () {
      button.disabled = true;
      button.textContent = "Sending…";
    });
    // Back button (bfcache): the form is usable again.
    window.addEventListener("pageshow", function () {
      button.disabled = false;
      button.textContent = label;
    });
  }

  function init() {
    reveal();
    guardForm();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
