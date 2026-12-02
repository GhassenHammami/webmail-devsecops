/*
 * Real User Monitoring beacon (course L6 - RUM).
 * Measures, in the visitor's own browser:
 *   - Navigation Timing phases: DNS, TCP, TTFB, DOM interactive/complete, load
 *   - Core Web Vitals: LCP, CLS, INP (approximation: slowest interaction)
 *   - The 3 slowest resources (Resource Timing)
 * and sends them once, when the page is hidden, with navigator.sendBeacon.
 * Synthetic robots are excluded (they identify themselves in the User-Agent).
 */
(function () {
  "use strict";
  if (!("performance" in window) || !navigator.sendBeacon) return;
  if (/SyntheticMonitor/.test(navigator.userAgent)) return;

  var page = (document.body && document.body.dataset.page) || "other";
  var lcp = null, cls = 0, inp = null, sent = false;

  function observe(type, cb, opts) {
    try {
      var po = new PerformanceObserver(function (list) { list.getEntries().forEach(cb); });
      po.observe(Object.assign({ type: type, buffered: true }, opts || {}));
    } catch (e) { /* metric not supported by this browser */ }
  }

  observe("largest-contentful-paint", function (e) { lcp = e.startTime; });
  observe("layout-shift", function (e) { if (!e.hadRecentInput) cls += e.value; });
  observe("event", function (e) {
    if (e.interactionId && (inp === null || e.duration > inp)) inp = e.duration;
  }, { durationThreshold: 40 });

  function navTimings() {
    var n = performance.getEntriesByType("navigation")[0];
    if (!n) return {};
    return {
      dns: n.domainLookupEnd - n.domainLookupStart,
      tcp: n.connectEnd - n.connectStart,
      ttfb: n.responseStart - n.requestStart,
      dom_interactive: n.domInteractive - n.startTime,
      dom_complete: n.domComplete - n.startTime,
      load: n.loadEventEnd > 0 ? n.loadEventEnd - n.startTime : undefined
    };
  }

  function slowResources() {
    return performance.getEntriesByType("resource")
      .map(function (r) { return { name: r.name.replace(location.origin, ""), duration: r.duration }; })
      .sort(function (a, b) { return b.duration - a.duration; })
      .slice(0, 3);
  }

  function send() {
    if (sent) return;
    sent = true;
    var payload = {
      page: page, nav: navTimings(), lcp: lcp, cls: cls, inp: inp,
      slow_resources: slowResources()
    };
    navigator.sendBeacon("/rum", new Blob([JSON.stringify(payload)], { type: "application/json" }));
  }

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") send();
  });
  window.addEventListener("pagehide", send);
})();
