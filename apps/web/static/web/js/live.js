// Live updates without reloading the page (checks finishing, PDFs becoming ready).
//
// A page that is still changing has <body data-live-every="<seconds>">. This script
// fetches the same page again in the background and swaps in every element marked
// data-live-region (matched by id) whose content changed. It stops once the fresh
// page no longer has data-live-every. The server renders everything, with the same
// login and ownership checks as a normal page view; this script adds no new data.
//
// Loaded as a static file: the Content-Security-Policy allows no inline script.
// Without JavaScript the <noscript> refresh in the page head does the same job.
(function () {
  "use strict";

  var MAX_DELAY = 30;            // seconds between polls at most
  var GIVE_UP_AFTER = 45 * 60;   // stop polling after this many seconds
  var started = Date.now();
  var timer = null;
  var failures = 0;

  function seconds(body) {
    var value = parseInt(body && body.getAttribute("data-live-every"), 10);
    return value > 0 ? value : 0;
  }

  function announce(text) {
    var box = document.getElementById("live-status");
    if (box && text) { box.textContent = text; }
  }

  function swap(fresh) {
    var regions = document.querySelectorAll("[data-live-region][id]");
    var changed = false;
    Array.prototype.forEach.call(regions, function (old) {
      var next = fresh.getElementById(old.id);
      if (!next || next.innerHTML === old.innerHTML) { return; }
      old.innerHTML = next.innerHTML;
      old.className = next.className;
      changed = true;
    });
    if (changed) {
      document.dispatchEvent(new CustomEvent("live:updated"));
      var note = fresh.body.getAttribute("data-live-done-text");
      if (!seconds(fresh.body) && note) { announce(note); }
    }
    var title = fresh.querySelector("title");
    if (title) { document.title = title.textContent; }
  }

  function schedule(delay) {
    if (timer) { clearTimeout(timer); }
    timer = setTimeout(poll, delay * 1000);
  }

  function poll() {
    timer = null;
    if ((Date.now() - started) / 1000 > GIVE_UP_AFTER) { return; }
    if (document.hidden) { return; }  // resumes on visibilitychange
    fetch(window.location.href, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "text/html", "X-Requested-With": "live" },
      redirect: "follow"
    }).then(function (response) {
      // Signed out meanwhile, or the page went away: stop quietly.
      if (!response.ok || response.redirected) { throw new Error("stop"); }
      return response.text();
    }).then(function (html) {
      failures = 0;
      var fresh = new DOMParser().parseFromString(html, "text/html");
      swap(fresh);
      var next = seconds(fresh.body);
      document.body.setAttribute("data-live-every", next ? String(next) : "");
      if (next) { schedule(next); }
    }).catch(function (err) {
      if (err && err.message === "stop") { return; }
      failures += 1;  // network hiccup: try again, more slowly
      schedule(Math.min(MAX_DELAY, seconds(document.body) * Math.pow(2, failures)));
    });
  }

  function start() {
    var delay = seconds(document.body);
    if (delay && window.fetch && window.DOMParser) { schedule(delay); }
  }

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden && !timer && seconds(document.body)) { schedule(1); }
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
