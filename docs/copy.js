/*
 * Adds a Copy button to every [data-copy] block (the install command box and the code blocks).
 * Without script the commands are still on the page as plain text.
 */
(function () {
	'use strict';

	// os-icons.svg sits beside this script, whatever page includes it.
	var ICONS = (document.currentScript ? document.currentScript.src : '').replace(/copy\.js.*$/, 'os-icons.svg');

	function icon(id) {
		var NS = 'http://www.w3.org/2000/svg';
		var svg = document.createElementNS(NS, 'svg');
		svg.setAttribute('class', 'dl-icon');
		svg.setAttribute('aria-hidden', 'true');
		// Sized here too: an svg with no size fills its box when the stylesheet is a stale cached copy.
		svg.setAttribute('width', '16');
		svg.setAttribute('height', '16');
		var use = document.createElementNS(NS, 'use');
		use.setAttribute('href', ICONS + '#' + id);
		svg.appendChild(use);
		return svg;
	}

	function mount(host) {
		var code = host.querySelector('code');
		if (!code) return;
		var copy = document.createElement('button');
		copy.type = 'button';
		copy.className = 'btn primary dl-copy';
		copy.setAttribute('aria-label', 'Copy the command');
		var label = document.createElement('span');
		label.textContent = 'Copy';
		copy.appendChild(icon('copy'));
		copy.appendChild(label);
		host.appendChild(copy);

		var resetTimer = 0;
		copy.addEventListener('click', function () {
			var done = function (text) {
				label.textContent = text;
				clearTimeout(resetTimer);
				resetTimer = setTimeout(function () { label.textContent = 'Copy'; }, 2000);
			};
			// Copy blocked (old browser, permissions): select the command so Ctrl+C takes it.
			var select = function () {
				var range = document.createRange();
				range.selectNodeContents(code);
				var sel = window.getSelection();
				sel.removeAllRanges();
				sel.addRange(range);
				done('Selected');
			};
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText(code.textContent).then(function () { done('Copied'); }, select);
			} else {
				select();
			}
		});
	}

	var hosts = document.querySelectorAll('[data-copy]');
	for (var i = 0; i < hosts.length; i++) mount(hosts[i]);
})();
