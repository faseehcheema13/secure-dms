/* Small progressive enhancements. No inline scripts exist: the CSP only allows this file. */
(function () {
  "use strict";

  function toHex(buffer) {
    return Array.prototype.map.call(new Uint8Array(buffer), function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
  }

  // Client-side operation #1: hash the chosen file in the browser (WebCrypto SHA-256).
  // The server recomputes the hash after upload and rejects the file if the two differ.
  document.querySelectorAll("input[type=file][data-hash-target]").forEach(function (input) {
    input.addEventListener("change", function () {
      var target = document.getElementById(input.getAttribute("data-hash-target"));
      var label = document.getElementById(input.getAttribute("data-hash-label"));
      if (target) { target.value = ""; }
      if (label) { label.textContent = ""; }
      var file = input.files && input.files[0];
      if (!file || !window.crypto || !window.crypto.subtle || !file.arrayBuffer) { return; }
      file.arrayBuffer()
        .then(function (buf) { return window.crypto.subtle.digest("SHA-256", buf); })
        .then(function (digest) {
          var hex = toHex(digest);
          if (target) { target.value = hex; }
          if (label) { label.textContent = "SHA-256 computed in your browser: " + hex; }
        })
        .catch(function () { /* hashing is optional; the server still verifies and signs */ });
    });
  });

  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) { event.preventDefault(); }
    });
  });

  document.querySelectorAll("[data-copy-target]").forEach(function (button) {
    button.addEventListener("click", function () {
      var el = document.getElementById(button.getAttribute("data-copy-target"));
      if (!el || !navigator.clipboard) { return; }
      navigator.clipboard.writeText(el.textContent.trim()).then(function () { button.textContent = "Copied"; });
    });
  });
})();
