/**
 * TrustShield Content Script
 *
 * PRIVACY NOTE: this script reads only structural/meta information that a
 * page already exposes about itself: script tags, resource timing entries,
 * form *structure* (never field values), and cookie/localStorage *counts*
 * (never their contents). It never reads passwords, form input values,
 * auth tokens, or message content.
 */

(function () {
  function collectPageData() {
    const scripts = Array.from(document.scripts).map((s) => ({
      src: s.src || "",
      inline: !s.src
    }));

    const resourceEntries = performance.getEntriesByType
      ? performance.getEntriesByType("resource")
      : [];
    const resources = resourceEntries.map((r) => ({ url: r.name, type: r.initiatorType }));

    const isHttps = location.protocol === "https:";
    let mixedContentCount = 0;
    if (isHttps) {
      for (const r of resources) {
        if (r.url.startsWith("http://")) mixedContentCount++;
      }
    }

    const forms = Array.from(document.forms).map((f) => {
      const hasPasswordField = !!f.querySelector('input[type="password"]');
      let action = f.action || location.href;
      let formIsHttps = true;
      try {
        formIsHttps = new URL(action, location.href).protocol === "https:";
      } catch {
        formIsHttps = isHttps;
      }
      return { action, hasPasswordField, isHttps: formIsHttps };
    });

    let cookieCount = 0;
    try {
      cookieCount = document.cookie ? document.cookie.split(";").filter(Boolean).length : 0;
    } catch {
      cookieCount = 0;
    }

    let localStorageKeyCount = 0;
    try {
      localStorageKeyCount = window.localStorage ? window.localStorage.length : 0;
    } catch {
      localStorageKeyCount = 0;
    }

    // Navigation-timing based redirect count (client-observable, no extra permission)
    let redirectCount = 0;
    try {
      const [navEntry] = performance.getEntriesByType("navigation");
      redirectCount = navEntry ? navEntry.redirectCount : 0;
    } catch {
      redirectCount = 0;
    }

    return {
      url: location.href,
      isHttps,
      scripts,
      resources,
      forms,
      mixedContentCount,
      cookieCount,
      localStorageKeyCount,
      redirectCount
    };
  }

  function sendSnapshot() {
    try {
      const pageData = collectPageData();
      chrome.runtime.sendMessage({ type: "TS_PAGE_DATA", pageData });
    } catch (err) {
      // Extension context may be invalidated on navigation — safe to ignore.
    }
  }

  // Initial collection once the page has settled, then again after a short
  // delay to catch late-loading (lazy) scripts/resources for a more
  // complete snapshot.
  sendSnapshot();
  setTimeout(sendSnapshot, 2500);
})();
