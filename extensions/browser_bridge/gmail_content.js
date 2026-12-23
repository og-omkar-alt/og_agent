// Local OS Agent — Gmail Web Content Script (Phase 5 — STRICTLY READ-ONLY)
// Hard structural invariant:
//   - ONLY supports `gmail.search` (reads visible search rows).
//   - ZERO compose, reply, send, archive, or delete code exists here.

(() => {
  if (window.__LOCAL_OS_AGENT_GMAIL_LOADED__) return;
  window.__LOCAL_OS_AGENT_GMAIL_LOADED__ = true;

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  const LEGACY_THREAD_ID_RE = /^[A-Za-z0-9_-]{6,64}$/;
  const ACCOUNT_INDEX_RE = /\/mail\/u\/(\d+)(?:\/|$)/;
  const EMAIL_IN_TITLE_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;

  function isElementVisible(el) {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    if (el.offsetParent === null) return false;
    const rect = el.getBoundingClientRect();
    if (!rect || rect.width <= 0 || rect.height <= 0) return false;
    let node = el;
    while (node && node.nodeType === 1) {
      const style = window.getComputedStyle(node);
      if (style && (style.display === "none" || style.visibility === "hidden")) {
        return false;
      }
      node = node.parentElement;
    }
    return true;
  }

  function getVisibleMainContainers() {
    return Array.from(document.querySelectorAll('div[role="main"]')).filter(isElementVisible);
  }

  function getVisibleRows() {
    const mains = getVisibleMainContainers();
    const out = [];
    for (const main of mains) {
      const rows = main.querySelectorAll("tr.zA");
      for (const row of rows) {
        if (isElementVisible(row)) out.push(row);
      }
    }
    return out;
  }

  function getAccountInfo() {
    const m = window.location.pathname.match(ACCOUNT_INDEX_RE);
    const idx = m ? m[1] : "0";
    const titleMatch = (document.title || "").match(EMAIL_IN_TITLE_RE);
    const account = titleMatch ? titleMatch[0] : `u/${idx}`;
    return { idx, account };
  }

  const NO_RESULTS_BANNER_RE = /no messages matched|no conversations matched|nothing in/i;

  function hasNoSearchResultsBanner(containers) {
    const mains = containers || getVisibleMainContainers();
    for (const main of mains) {
      const emptyCells = main.querySelectorAll("td.TC");
      for (const td of emptyCells) {
        if (isElementVisible(td) && NO_RESULTS_BANNER_RE.test(td.textContent || "")) {
          return true;
        }
      }
      const txt = (main.innerText || "").slice(0, 1200);
      if (NO_RESULTS_BANNER_RE.test(txt)) {
        return true;
      }
    }
    return false;
  }

  function isGmailLoading() {
    const splash = document.querySelector("#loading");
    if (splash && isElementVisible(splash)) {
      return true;
    }
    const loaders = document.querySelectorAll(".vY .vX, .loading");
    for (const el of loaders) {
      if (isElementVisible(el) && /loading/i.test(el.textContent || "")) {
        return true;
      }
    }
    return false;
  }

  function getFirstVisibleRowSig() {
    const rows = getVisibleRows();
    if (rows.length === 0) return "";
    const r = rows[0];
    const tid = r.getAttribute("data-legacy-thread-id") || r.querySelector("[data-legacy-thread-id]")?.getAttribute("data-legacy-thread-id") || "";
    const subj = (r.querySelector(".bog span") || r.querySelector(".bog"))?.textContent || "";
    return `${r.id}|${tid}|${subj.slice(0, 60)}`;
  }

  function extractVisibleThreads(limit, encodedQuery) {
    const capped = Math.max(1, Math.min(Number(limit) || 5, 8));
    const rows = getVisibleRows();
    const { idx, account } = getAccountInfo();
    const threads = [];
    for (let i = 0; i < rows.length && threads.length < capped; i++) {
      const row = rows[i];
      const senderEl = row.querySelector(".yW span[email]") || row.querySelector(".yW span");
      const subjectEl = row.querySelector(".bog span") || row.querySelector(".bog");
      const snippetEl = row.querySelector(".y2");
      const dateEl = row.querySelector(".xW span") || row.querySelector(".xW");
      const tidEl = row.hasAttribute("data-legacy-thread-id")
        ? row
        : row.querySelector("[data-legacy-thread-id]");
      const rawTid = (tidEl?.getAttribute("data-legacy-thread-id") || "").trim();
      const threadUrl = LEGACY_THREAD_ID_RE.test(rawTid)
        ? `https://mail.google.com/mail/u/${idx}/#search/${encodedQuery}/${rawTid}`
        : `https://mail.google.com/mail/u/${idx}/#search/${encodedQuery}`;

      const sender = (senderEl?.getAttribute("email") || senderEl?.textContent || "Unknown").trim();
      const subject = (subjectEl?.textContent || "(No subject)").trim();
      const snippet = (snippetEl?.textContent || "").replace(/^\s*-\s*/, "").trim();
      const date = (dateEl?.getAttribute("title") || dateEl?.textContent || "").trim();

      threads.push({
        uid: rawTid || row.id || `gmail_dom_${idx}_${i}`,
        account: account.slice(0, 80),
        url: threadUrl,
        sender: sender.slice(0, 100),
        subject: subject.slice(0, 140),
        snippet: snippet.slice(0, 260),
        date: date.slice(0, 60),
      });
    }
    return threads;
  }

  async function searchGmail(query, limit) {
    const cleaned = String(query || "").trim().slice(0, 140);
    if (!cleaned) {
      return { ok: false, error: "Gmail search query cannot be empty." };
    }
    const encodedQuery = encodeURIComponent(cleaned);
    const targetHash = `#search/${encodedQuery}`;
    const prevMain = getVisibleMainContainers()[0] || null;
    const prevSig = getFirstVisibleRowSig();
    const navigated = window.location.hash !== targetHash;
    if (navigated) {
      window.location.hash = targetHash;
    }

    const deadline = Date.now() + 3500;
    while (Date.now() < deadline) {
      await sleep(200);
      if (isGmailLoading()) continue;
      const mains = getVisibleMainContainers();
      if (mains.length > 0 && hasNoSearchResultsBanner(mains)) {
        return { ok: true, threads: [] };
      }
      const curMain = mains[0] || null;
      const curSig = getFirstVisibleRowSig();
      if (!navigated && curMain && curSig) {
        break;
      }
      if (navigated && curMain && (curMain !== prevMain || curSig !== prevSig)) {
        break;
      }
    }

    const threads = extractVisibleThreads(limit, encodedQuery);
    return { ok: true, threads };
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;
    if (msg.cmd === "gmail.search") {
      searchGmail(msg.params?.query, msg.params?.limit).then(sendResponse);
      return true;
    }
    sendResponse({ ok: false, error: `Unsupported Gmail read-only command: ${String(msg.cmd)}` });
    return false;
  });
})();
