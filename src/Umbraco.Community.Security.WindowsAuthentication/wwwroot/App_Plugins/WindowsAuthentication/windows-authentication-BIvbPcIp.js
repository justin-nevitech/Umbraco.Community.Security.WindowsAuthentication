//#region src/windows-authentication.ts
var e = "X-Umb-Authorization", t = "X-Umb-Authorization-Status", n = [
	"/server/status",
	"/server/configuration",
	"/manifest/manifest/public",
	"/security/back-office/"
];
function r() {
	let e = document.querySelector("umb-app")?.getAttribute("server-url");
	if (e) try {
		return new URL(e, document.baseURI).origin;
	} catch {
		return;
	}
}
function i(e) {
	try {
		let t = new URL(e, document.baseURI);
		return (t.origin === location.origin || t.origin === r()) && t.pathname.toLowerCase().startsWith("/umbraco/");
	} catch {
		return !1;
	}
}
function a(e) {
	return e !== null && /^bearer +\S/i.test(e);
}
function o(e, t) {
	return e === 403 && t === "401";
}
function s(t, n, r) {
	if (t !== 401) return;
	r.unauthorizedNotHidden++;
	let i = new URL(n, document.baseURI).pathname;
	console.warn(`[WindowsAuthentication] ${i} returned 401. It was sent with ${e}, but the server did not restore the bearer token, so IIS adds its Windows challenge and the browser may prompt for credentials. Check the site log for Umbraco.Community.Security.WindowsAuthentication warnings, and anything between the browser and the server (a proxy, WAF or gateway) that may remove the header.`);
}
function c(e, n) {
	if (!o(e.status, e.headers.get(t))) return e;
	n.unauthorizedRestored++;
	let r = new Headers(e.headers);
	r.delete(t);
	let i = new Response(e.body, {
		status: 401,
		statusText: "Unauthorized",
		headers: r
	});
	return Object.defineProperties(i, {
		url: { value: e.url },
		redirected: { value: e.redirected }
	}), i;
}
function l(t) {
	let n = window.fetch.bind(window);
	window.fetch = (r, o) => {
		if (!i(r instanceof Request ? r.url : r)) return n(r, o);
		let l = new Headers(o?.headers ?? (r instanceof Request ? r.headers : void 0)), u = l.get("Authorization");
		return a(u) ? (l.set(e, u), l.delete("Authorization"), t.rewrites.fetch++, n(r, {
			...o,
			headers: l
		}).then((e) => (s(e.status, e.url, t), c(e, t)))) : n(r, o);
	};
}
function u(n) {
	let r = /* @__PURE__ */ new WeakSet(), c = /* @__PURE__ */ new WeakSet(), l = /* @__PURE__ */ new WeakSet(), u = /* @__PURE__ */ new WeakSet(), d = XMLHttpRequest.prototype, f = d.open, p = d.setRequestHeader, m = d.getResponseHeader, h = Object.getOwnPropertyDescriptor(d, "status").get, g = Object.getOwnPropertyDescriptor(d, "statusText").get;
	d.open = function(e, t, ...n) {
		return i(t) ? r.add(this) : r.delete(this), c.delete(this), l.delete(this), f.call(this, e, t, ...n);
	};
	function _() {
		c.has(this) && s(h.call(this), this.responseURL, n);
	}
	d.setRequestHeader = function(t, i) {
		return r.has(this) && t.toLowerCase() === "authorization" && a(i) ? (n.rewrites.xhr++, c.add(this), u.has(this) || (u.add(this), this.addEventListener("loadend", _)), p.call(this, e, i)) : p.call(this, t, i);
	};
	let v = (e) => !c.has(e) || !o(h.call(e), m.call(e, t)) ? !1 : (l.has(e) || (l.add(e), n.unauthorizedRestored++), !0);
	Object.defineProperty(d, "status", {
		configurable: !0,
		enumerable: !0,
		get: function() {
			return v(this) ? 401 : h.call(this);
		}
	}), Object.defineProperty(d, "statusText", {
		configurable: !0,
		enumerable: !0,
		get: function() {
			return v(this) ? "Unauthorized" : g.call(this);
		}
	});
}
function d(e) {
	if (typeof PerformanceObserver > "u") return;
	let t = new PerformanceObserver((t) => {
		for (let r of t.getEntries()) {
			if (r.startTime >= e.installedAt || !r.name.includes("/umbraco/management/api/")) continue;
			let t = new URL(r.name).pathname;
			e.preInstallRequests.push(t), n.some((e) => t.includes(e)) || console.warn(`[WindowsAuthentication] ${t} started before the client script was installed and may have been sent with a bearer token.`);
		}
	});
	t.observe({
		type: "resource",
		buffered: !0
	}), setTimeout(() => t.disconnect(), 3e4);
}
if (!window.__umbWindowsAuthentication) {
	let e = {
		installedAt: performance.now(),
		rewrites: {
			fetch: 0,
			xhr: 0
		},
		unauthorizedRestored: 0,
		unauthorizedNotHidden: 0,
		preInstallRequests: []
	};
	l(e), u(e), d(e), window.__umbWindowsAuthentication = e, console.info(`[WindowsAuthentication] installed after ${Math.round(e.installedAt)} ms`);
}
//#endregion

//# sourceMappingURL=windows-authentication-BIvbPcIp.js.map