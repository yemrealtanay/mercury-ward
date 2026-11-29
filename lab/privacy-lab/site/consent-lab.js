// LOCAL LAB ONLY (S4-02). Helpers for the consent scenario pages. The tags
// below use real tracker hosts so the scanners can recognise them; in lab
// mode the scanner contacts only privacy-lab, so none of them is fetched.
// The ids are made up and cookie values are dummies.
var MWLab = (function () {
  function addScript(src) {
    var s = document.createElement("script");
    s.async = true;
    s.src = src;
    document.head.appendChild(s);
  }
  function addPixel(src) {
    var img = new Image(1, 1);
    img.src = src;
    document.body.appendChild(img);
  }
  return {
    advertising: function () {
      addScript("https://connect.facebook.net/en_US/fbevents.js");
      addPixel("https://www.facebook.com/tr?id=0&ev=PageView&noscript=1");
      document.cookie = "_fbp=fb.1.0000000000000.0000000000; path=/; max-age=7776000";
    },
    sessionReplay: function () {
      addScript("https://static.hotjar.com/c/hotjar-0.js?sv=6");
      document.cookie = "_hjSessionUser_0=lab; path=/; max-age=31536000";
    },
    analytics: function () {
      addPixel("https://www.google-analytics.com/g/collect?v=2&tid=G-LAB0000");
      document.cookie = "_ga=GA1.1.000000000.0000000000; path=/; max-age=63072000";
    },
    hide: function (id) {
      var el = document.getElementById(id);
      if (el) { el.style.display = "none"; }
    },
    remember: function (choice) {
      document.cookie = "lab_consent=" + choice + "; path=/; max-age=31536000; SameSite=Lax";
    }
  };
})();
