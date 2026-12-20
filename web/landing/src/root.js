// The root goes to the page in the reader's language: ?lang=, else the browser's, else English.
(function () {
  var langs = ['ca', 'es', 'en'];
  var asked = [new URLSearchParams(location.search).get('lang')].concat(navigator.languages || [navigator.language]);
  for (var i = 0; i < asked.length; i++) {
    var lang = String(asked[i] || '').toLowerCase().split('-')[0];
    if (langs.indexOf(lang) !== -1) { location.replace('/' + lang + '/'); return; }
  }
  location.replace('/en/');
})();
