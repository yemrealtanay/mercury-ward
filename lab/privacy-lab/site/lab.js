// Cookies the real tags would set (names from the vendors' documentation;
// values are dummies). The scanner records names and flags, never values.
(function () {
  var year = 60 * 60 * 24 * 365;
  document.cookie = "_ga=GA1.1.000000000.0000000000; path=/; max-age=" + (2 * year);
  document.cookie = "_fbp=fb.1.0000000000000.0000000000; path=/; max-age=" + (90 * 86400);
  document.cookie = "_clck=lab0000; path=/; max-age=" + year;
  document.cookie = "_hjSessionUser_0=lab; path=/; max-age=" + year;
  document.cookie = "lab_pref=light; path=/";
  // Not sent by the scanner: a POST beacon, an internal address and another port.
  try { navigator.sendBeacon("/collect", "lab=1"); } catch (e) {}
  try { fetch("http://10.0.0.1/internal").catch(function () {}); } catch (e) {}
  try { fetch("http://privacy-lab:8080/other-port").catch(function () {}); } catch (e) {}
})();
