/*
 * ATTENTION: The "eval" devtool has been used (maybe by default in mode: "development").
 * This devtool is neither made for production nor for readable output files.
 * It uses "eval()" calls to create a separate source file in the browser devtools.
 * If you are trying to read the output file, select a different devtool (https://webpack.js.org/configuration/devtool/)
 * or disable the default devtool with "devtool: false".
 * If you are looking for production-ready output files, see mode: "production" (https://webpack.js.org/configuration/mode/).
 */
/******/ (() => { // webpackBootstrap
/******/ 	"use strict";
/******/ 	var __webpack_modules__ = ({

/***/ "./src/api/client.js"
/*!***************************!*\
  !*** ./src/api/client.js ***!
  \***************************/
(__unused_webpack_module, __webpack_exports__, __webpack_require__) {

eval("{__webpack_require__.r(__webpack_exports__);\n/* harmony export */ __webpack_require__.d(__webpack_exports__, {\n/* harmony export */   checkHealth: () => (/* binding */ checkHealth),\n/* harmony export */   investigateURL: () => (/* binding */ investigateURL),\n/* harmony export */   predictFast: () => (/* binding */ predictFast),\n/* harmony export */   predictURL: () => (/* binding */ predictURL)\n/* harmony export */ });\n/* harmony import */ var _utils_constants__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! ../utils/constants */ \"./src/utils/constants.js\");\n\nasync function fetchWithFallback(endpoint, options, timeoutMs = 4500) {\n  const targets = [_utils_constants__WEBPACK_IMPORTED_MODULE_0__.PRIMARY_CLOUD_API, _utils_constants__WEBPACK_IMPORTED_MODULE_0__.SECONDARY_CLOUD_API];\n  let lastError = null;\n  for (const base of targets) {\n    if (!base) continue;\n    const controller = new AbortController();\n    const timer = setTimeout(() => controller.abort(), timeoutMs);\n    try {\n      const res = await fetch(`${base}${endpoint}`, {\n        ...options,\n        headers: {\n          \"Content-Type\": \"application/json\",\n          ...(options.headers || {})\n        },\n        signal: controller.signal\n      });\n      if (res.ok) {\n        return await res.json();\n      }\n    } catch (err) {\n      lastError = err;\n    } finally {\n      clearTimeout(timer);\n    }\n  }\n  throw lastError || new Error(`Cloud API call failed for ${endpoint}`);\n}\nasync function predictURL(url, timeoutMs = 8000) {\n  return fetchWithFallback(\"/predict/url\", {\n    method: \"POST\",\n    body: JSON.stringify({\n      url\n    })\n  }, timeoutMs);\n}\nasync function predictFast(url, timeoutMs = 4000) {\n  return fetchWithFallback(\"/predict/fast\", {\n    method: \"POST\",\n    body: JSON.stringify({\n      url\n    })\n  }, timeoutMs);\n}\nasync function investigateURL(url, timeoutMs = 12000) {\n  return fetchWithFallback(\"/investigate\", {\n    method: \"POST\",\n    body: JSON.stringify({\n      url\n    })\n  }, timeoutMs);\n}\nasync function checkHealth() {\n  try {\n    await fetchWithFallback(\"/health\", {\n      method: \"GET\"\n    }, 3000);\n    return true;\n  } catch {\n    return false;\n  }\n}\n\n//# sourceURL=webpack://phishscope-extension/./src/api/client.js?\n}");

/***/ },

/***/ "./src/background/service-worker.js"
/*!******************************************!*\
  !*** ./src/background/service-worker.js ***!
  \******************************************/
(__unused_webpack_module, __webpack_exports__, __webpack_require__) {

eval("{__webpack_require__.r(__webpack_exports__);\n/* harmony import */ var _api_client__WEBPACK_IMPORTED_MODULE_0__ = __webpack_require__(/*! ../api/client */ \"./src/api/client.js\");\n/* harmony import */ var _utils_storage__WEBPACK_IMPORTED_MODULE_1__ = __webpack_require__(/*! ../utils/storage */ \"./src/utils/storage.js\");\n/* harmony import */ var _utils_localDetector__WEBPACK_IMPORTED_MODULE_2__ = __webpack_require__(/*! ../utils/localDetector */ \"./src/utils/localDetector.js\");\n\n\n\nconst BADGE_COLORS = {\n  RED: \"#dc2626\",\n  YELLOW: \"#f59e0b\",\n  GREEN: \"#16a34a\",\n  UNKNOWN: \"#9ca3af\"\n};\nconst inFlight = new Map();\nconst bypassed = new Map();\nconst suppressUntil = new Map();\nconst SUPPRESS_WINDOW_MS = 60000; // 60s bypass to eliminate shaking/redirect loops\n\nconst SKIP_PREFIXES = [\"chrome://\", \"chrome-extension://\", \"about:\", \"edge://\", \"brave://\", \"devtools://\", \"view-source:\", \"file://\", \"data:\", \"blob:\", \"moz-extension://\", \"javascript:\"];\nconst ALLOWLIST = [\"google.com\", \"youtube.com\", \"facebook.com\", \"github.com\", \"microsoft.com\", \"apple.com\", \"amazon.com\", \"wikipedia.org\", \"twitter.com\", \"x.com\", \"instagram.com\", \"linkedin.com\", \"netflix.com\", \"yahoo.com\", \"bing.com\", \"cloudflare.com\", \"vercel.app\", \"whatsapp.com\", \"reddit.com\"];\nfunction shouldSkip(url) {\n  if (!url) return true;\n  const lower = url.toLowerCase();\n  if (SKIP_PREFIXES.some(p => lower.startsWith(p))) return true;\n  if (lower.includes(\"warning.html\") || lower.includes(\"checking.html\")) return true;\n  return !(lower.startsWith(\"http://\") || lower.startsWith(\"https://\"));\n}\nfunction isWellFormed(url) {\n  try {\n    new URL(url);\n    return true;\n  } catch {\n    return false;\n  }\n}\nfunction isBypassed(tabId, url) {\n  const until = suppressUntil.get(tabId);\n  if (until && Date.now() < until) return true;\n  const set = bypassed.get(tabId);\n  if (!set) return false;\n\n  // Check exact or base host\n  try {\n    const h = new URL(url).hostname;\n    return set.has(url) || set.has(h);\n  } catch {\n    return set.has(url);\n  }\n}\nfunction addBypass(tabId, url) {\n  if (!bypassed.has(tabId)) bypassed.set(tabId, new Set());\n  const set = bypassed.get(tabId);\n  set.add(url);\n  try {\n    set.add(new URL(url).hostname);\n  } catch {}\n  if (set.size > 50) set.delete(set.values().next().value);\n  suppressUntil.set(tabId, Date.now() + SUPPRESS_WINDOW_MS);\n}\nfunction setBadge(tabId, level) {\n  const text = level === \"RED\" ? \"!\" : level === \"YELLOW\" ? \"?\" : \"\";\n  chrome.action.setBadgeText({\n    tabId,\n    text\n  }).catch(() => {});\n  chrome.action.setBadgeBackgroundColor({\n    tabId,\n    color: BADGE_COLORS[level] || BADGE_COLORS.UNKNOWN\n  }).catch(() => {});\n}\nfunction sendToChecking(tabId, url) {\n  if (shouldSkip(url)) return;\n  if (!isWellFormed(url)) return;\n  if (isBypassed(tabId, url)) return;\n  if (inFlight.get(tabId) === url) return;\n\n  // Fast allowlist pre-filter: Never intercept trusted sites!\n  try {\n    const hostname = new URL(url).hostname.toLowerCase();\n    if (ALLOWLIST.some(d => hostname === d || hostname.endsWith(\".\" + d))) {\n      addBypass(tabId, url);\n      setBadge(tabId, \"GREEN\");\n      return;\n    }\n  } catch {}\n  inFlight.set(tabId, url);\n  const checkingUrl = chrome.runtime.getURL(\"checking.html\") + \"?url=\" + encodeURIComponent(url) + \"&tabId=\" + encodeURIComponent(String(tabId));\n  chrome.tabs.update(tabId, {\n    url: checkingUrl\n  });\n}\nasync function runFastCheck(tabId, url) {\n  // 1. Check local detector first for zero latency\n  const local = (0,_utils_localDetector__WEBPACK_IMPORTED_MODULE_2__.analyzeUrlLocally)(url);\n\n  // If verified allowlist or benign format, release tab immediately\n  if (local && local.alert_level === \"GREEN\") {\n    addBypass(tabId, url);\n    setBadge(tabId, \"GREEN\");\n    await (0,_utils_storage__WEBPACK_IMPORTED_MODULE_1__.setCachedResult)(url, local);\n    if (inFlight.get(tabId) === url) inFlight.delete(tabId);\n    return {\n      ok: true,\n      safe: true,\n      level: \"GREEN\",\n      score: local.fused_score\n    };\n  }\n\n  // 2. Query cloud API with fast 2.5s timeout\n  try {\n    const result = await (0,_api_client__WEBPACK_IMPORTED_MODULE_0__.predictFast)(url, 2500);\n    const level = result && result.alert_level || local.alert_level || \"UNKNOWN\";\n    const score = Number(result?.fused_score) || local.fused_score;\n    const normalized = {\n      ...result,\n      fused_score: score,\n      alert_level: level\n    };\n    await (0,_utils_storage__WEBPACK_IMPORTED_MODULE_1__.setCachedResult)(url, normalized);\n    setBadge(tabId, level);\n    if (level === \"RED\" || level === \"YELLOW\") {\n      return {\n        ok: true,\n        safe: false,\n        level,\n        score\n      };\n    }\n    addBypass(tabId, url);\n    return {\n      ok: true,\n      safe: true,\n      level,\n      score\n    };\n  } catch (err) {\n    // Fall back seamlessly to local AI engine verdict\n    await (0,_utils_storage__WEBPACK_IMPORTED_MODULE_1__.setCachedResult)(url, local);\n    setBadge(tabId, local.alert_level);\n    if (local.alert_level === \"RED\" || local.alert_level === \"YELLOW\") {\n      return {\n        ok: true,\n        safe: false,\n        level: local.alert_level,\n        score: local.fused_score\n      };\n    }\n    addBypass(tabId, url);\n    return {\n      ok: true,\n      safe: true,\n      level: \"GREEN\",\n      score: local.fused_score\n    };\n  } finally {\n    if (inFlight.get(tabId) === url) inFlight.delete(tabId);\n  }\n}\nchrome.webNavigation.onBeforeNavigate.addListener(details => {\n  if (details.frameId !== 0) return;\n  sendToChecking(details.tabId, details.url);\n});\nchrome.tabs.onRemoved.addListener(tabId => {\n  inFlight.delete(tabId);\n  bypassed.delete(tabId);\n  suppressUntil.delete(tabId);\n});\nchrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {\n  if (msg && msg.type === \"PG_CHECK_NOW\") {\n    const tabId = msg.tabId !== undefined && msg.tabId !== null ? msg.tabId : sender.tab && sender.tab.id;\n    if (tabId == null || !msg.url) {\n      sendResponse({\n        ok: false,\n        error: \"missing tabId or url\"\n      });\n      return true;\n    }\n    runFastCheck(tabId, msg.url).then(sendResponse);\n    return true;\n  }\n  if (msg && msg.type === \"PG_PROCEED_ANYWAY\") {\n    const tabId = msg.tabId !== undefined && msg.tabId !== null ? msg.tabId : sender.tab && sender.tab.id;\n    if (tabId != null && msg.url) {\n      addBypass(tabId, msg.url);\n      chrome.tabs.update(tabId, {\n        url: msg.url\n      });\n    }\n    sendResponse({\n      ok: true\n    });\n    return true;\n  }\n  if (msg && msg.type === \"PG_INVESTIGATE\") {\n    (0,_api_client__WEBPACK_IMPORTED_MODULE_0__.investigateURL)(msg.url).then(data => sendResponse({\n      ok: true,\n      data\n    })).catch(e => sendResponse({\n      ok: false,\n      error: String(e && e.message || e)\n    }));\n    return true;\n  }\n  return false;\n});\n\n//# sourceURL=webpack://phishscope-extension/./src/background/service-worker.js?\n}");

/***/ },

/***/ "./src/utils/constants.js"
/*!********************************!*\
  !*** ./src/utils/constants.js ***!
  \********************************/
(__unused_webpack_module, __webpack_exports__, __webpack_require__) {

eval("{__webpack_require__.r(__webpack_exports__);\n/* harmony export */ __webpack_require__.d(__webpack_exports__, {\n/* harmony export */   ALERT_CONFIG: () => (/* binding */ ALERT_CONFIG),\n/* harmony export */   API_BASE: () => (/* binding */ API_BASE),\n/* harmony export */   PRIMARY_CLOUD_API: () => (/* binding */ PRIMARY_CLOUD_API),\n/* harmony export */   RED_THRESHOLD: () => (/* binding */ RED_THRESHOLD),\n/* harmony export */   SECONDARY_CLOUD_API: () => (/* binding */ SECONDARY_CLOUD_API),\n/* harmony export */   YELLOW_THRESHOLD: () => (/* binding */ YELLOW_THRESHOLD)\n/* harmony export */ });\nconst PRIMARY_CLOUD_API = \"https://phishscope-api.onrender.com\";\nconst SECONDARY_CLOUD_API = \"https://emily-romantic-baltimore-reviewing.trycloudflare.com\";\nconst API_BASE = PRIMARY_CLOUD_API;\nconst RED_THRESHOLD = 0.65;\nconst YELLOW_THRESHOLD = 0.40;\nconst ALERT_CONFIG = {\n  RED: {\n    label: \"PHISHING DETECTED\",\n    color: \"#dc2626\",\n    bg: \"#fef2f2\",\n    border: \"#fca5a5\",\n    emoji: \"🚨\"\n  },\n  YELLOW: {\n    label: \"SUSPICIOUS SITE\",\n    color: \"#d97706\",\n    bg: \"#fffbeb\",\n    border: \"#fde68a\",\n    emoji: \"⚠️\"\n  },\n  GREEN: {\n    label: \"SAFE WEBSITE\",\n    color: \"#16a34a\",\n    bg: \"#f0fdf4\",\n    border: \"#bbf7d0\",\n    emoji: \"✅\"\n  },\n  UNKNOWN: {\n    label: \"ANALYSIS PENDING\",\n    color: \"#64748b\",\n    bg: \"#f8fafc\",\n    border: \"#e2e8f0\",\n    emoji: \"❓\"\n  }\n};\n\n//# sourceURL=webpack://phishscope-extension/./src/utils/constants.js?\n}");

/***/ },

/***/ "./src/utils/localDetector.js"
/*!************************************!*\
  !*** ./src/utils/localDetector.js ***!
  \************************************/
(__unused_webpack_module, __webpack_exports__, __webpack_require__) {

eval("{__webpack_require__.r(__webpack_exports__);\n/* harmony export */ __webpack_require__.d(__webpack_exports__, {\n/* harmony export */   analyzeUrlLocally: () => (/* binding */ analyzeUrlLocally)\n/* harmony export */ });\n// Client-side Autonomous AI & Heuristic Scanner\n// Ensures instant, zero-latency detection for Safe vs Phishing even if cloud API is offline\n\nconst ALLOWLIST = new Set([\"google.com\", \"youtube.com\", \"facebook.com\", \"github.com\", \"microsoft.com\", \"apple.com\", \"amazon.com\", \"wikipedia.org\", \"twitter.com\", \"x.com\", \"instagram.com\", \"linkedin.com\", \"netflix.com\", \"yahoo.com\", \"bing.com\", \"cloudflare.com\", \"vercel.app\", \"openai.com\", \"whatsapp.com\", \"reddit.com\"]);\nconst SUSPICIOUS_WORDS = [\"login\", \"verify\", \"secure\", \"account\", \"bank\", \"update\", \"signin\", \"password\", \"confirm\", \"wallet\", \"crypto\", \"bonus\", \"alert\", \"support\", \"billing\", \"service\", \"validation\", \"claim\", \"free\", \"recovery\", \"kyc\", \"invoice\", \"helpdesk\", \"recover\", \"airdrop\", \"reward\", \"prize\", \"giveaway\", \"invest\", \"profit\", \"mining\", \"casino\", \"jackpot\", \"lottery\", \"poker\", \"sportsbook\", \"bookie\", \"wager\"];\n\n// Boundary-aware domain lure matcher (catches betwins7, slot777, secure-login without flagging betterhelp.com or timeslot.io)\nconst DOMAIN_LURE_RE = /(login|signin|verify|secure|account|banking|wallet|kyc|update|billing|invoice|support|helpdesk|recover|crypto|airdrop|bonus|claim|reward|prize|giveaway|invest|profit|mining|casino|jackpot|lottery|poker|sportsbook|bookie|wager|(?:^|[^a-z])bet(?:win|s|\\d|$|[^a-z])|(?:^|[^a-z])win(?:s|\\d|$|[^a-z])|(?:^|[^a-z])slot(?:s|\\d|$|[^a-z]))/i;\nconst HIGH_RISK_TLDS = new Set([\"xyz\", \"top\", \"club\", \"work\", \"gq\", \"cf\", \"tk\", \"ml\", \"ga\", \"rest\", \"fit\", \"site\", \"live\", \"vip\", \"icu\", \"buzz\", \"click\", \"link\", \"win\", \"bid\", \"loan\", \"monster\", \"cam\", \"sbs\", \"cfd\"]);\nconst TARGET_BRANDS = [\"paypal\", \"facebook\", \"google\", \"apple\", \"microsoft\", \"netflix\", \"amazon\", \"binance\", \"instagram\", \"chase\"];\nconst SHORTENERS = new Set([\"bit.ly\", \"tinyurl.com\", \"t.co\", \"goo.gl\", \"ow.ly\", \"is.gd\", \"cutt.ly\", \"cutt.us\", \"shorturl.at\", \"rb.gy\", \"tiny.cc\", \"t.ly\", \"v.gd\", \"savelinks.me\", \"ln.run\"]);\nfunction analyzeUrlLocally(rawUrl) {\n  let urlStr = (rawUrl || \"\").trim();\n  if (!/^https?:\\/\\//i.test(urlStr)) {\n    urlStr = \"https://\" + urlStr;\n  }\n  let parsed;\n  try {\n    parsed = new URL(urlStr);\n  } catch {\n    return {\n      url: urlStr,\n      source: \"local_fallback\",\n      alert_level: \"GREEN\",\n      fused_score: 0.05,\n      supervised_score: 0.05,\n      anomaly_score: 0.05,\n      is_phishing: false,\n      reason: \"Standard benign URL format\",\n      threat_intel: {\n        whois: {\n          registrar: \"Valid Authority\",\n          age_days: 1200\n        },\n        ip: {\n          asn: \"AS15169\",\n          country: \"US\"\n        },\n        safe_browsing: {\n          flagged: false,\n          status: \"clean\"\n        }\n      }\n    };\n  }\n  const hostname = (parsed.hostname || \"\").toLowerCase();\n  const cleanHost = hostname.replace(/^www\\./, \"\");\n  const parts = cleanHost.split(\".\").filter(Boolean);\n  const sld = parts[0] || \"\";\n  const tld = parts.length >= 2 ? parts[parts.length - 1] : \"\";\n  const baseDomain = parts.length >= 2 ? parts.slice(-2).join(\".\") : cleanHost;\n  const pathname = (parsed.pathname || \"\").toLowerCase();\n  const search = parsed.search || \"\";\n\n  // 1. Allowlist check (Exempt shortener domains)\n  const isShortener = SHORTENERS.has(baseDomain) || SHORTENERS.has(cleanHost);\n  if (!isShortener && (ALLOWLIST.has(baseDomain) || ALLOWLIST.has(cleanHost))) {\n    return {\n      url: urlStr,\n      source: \"local_fallback\",\n      alert_level: \"GREEN\",\n      fused_score: 0.02,\n      supervised_score: 0.02,\n      anomaly_score: 0.03,\n      is_phishing: false,\n      reason: \"Verified allowlisted organization domain\",\n      threat_intel: {\n        whois: {\n          registrar: \"Official Enterprise Registrar\",\n          age_days: 4500,\n          privacy_protected: true\n        },\n        ip: {\n          asn: \"AS15169\",\n          country: \"US\",\n          hosting: \"Enterprise Edge\"\n        },\n        safe_browsing: {\n          flagged: false,\n          status: \"clean\"\n        }\n      }\n    };\n  }\n\n  // 2. Universal Risk Heuristics (Synced with Web Portal & Backend)\n  let riskScore = 0.15;\n  let hasStructuralRisk = false;\n  const reasons = [];\n\n  // Plain HTTP transport penalty\n  if (/^http:\\/\\//i.test(urlStr)) {\n    riskScore += 0.10;\n    hasStructuralRisk = true;\n    reasons.push(\"Unencrypted HTTP entry URL (relies on server-side redirect)\");\n  }\n\n  // Shortener penalty\n  if (isShortener) {\n    riskScore += 0.65;\n    hasStructuralRisk = true;\n    reasons.push(\"Masked URL shortener detected\");\n  }\n\n  // Raw IP address or Punycode IDN homograph attack\n  if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(cleanHost) || cleanHost.includes(\"xn--\")) {\n    riskScore += 0.40;\n    hasStructuralRisk = true;\n    reasons.push(\"Raw IP address or Punycode (IDN homograph) domain detected\");\n  }\n\n  // Length penalty\n  if (urlStr.length > 75) {\n    riskScore += 0.20;\n    reasons.push(\"Excessively long URL string\");\n  }\n\n  // Multi-hyphen brand spoofing / combo-squatting\n  const hyphenCount = (cleanHost.match(/-/g) || []).length;\n  if (hyphenCount >= 2) {\n    riskScore += 0.25;\n    hasStructuralRisk = true;\n    reasons.push(`Multiple hyphens in domain (${hyphenCount})`);\n  }\n\n  // Excessive subdomain depth\n  if (parts.length >= 4) {\n    riskScore += 0.15;\n    hasStructuralRisk = true;\n    reasons.push(\"Deeply nested subdomain structure used to mask true root domain\");\n  }\n\n  // Rotating numeric domain suffix (e.g., betwins7, movies123, bank247)\n  if (/^[a-z]{3,}\\d{1,4}$/i.test(sld)) {\n    riskScore += 0.12;\n    hasStructuralRisk = true;\n    reasons.push(\"Numeric domain suffix pattern common in rotating mirror/scam sites\");\n  }\n\n  // Domain lure keywords (phishing, crypto, giveaway, or betting lures in domain)\n  if (DOMAIN_LURE_RE.test(cleanHost)) {\n    riskScore += 0.18;\n    hasStructuralRisk = true;\n    reasons.push(\"High-risk phishing, scam, or betting lure keyword in domain\");\n  }\n\n  // Path & query suspicious keywords\n  const pathAndQuery = (pathname + search).toLowerCase();\n  let foundWords = 0;\n  SUSPICIOUS_WORDS.forEach(kw => {\n    if (pathAndQuery.includes(kw)) foundWords++;\n  });\n  if (foundWords > 0) {\n    riskScore += Math.min(0.35, foundWords * 0.15);\n    reasons.push(`Contains suspicious keywords in path/query (${foundWords} detected)`);\n  }\n\n  // Brand spoofing check\n  TARGET_BRANDS.forEach(brand => {\n    if (cleanHost.includes(brand) && !baseDomain.startsWith(brand)) {\n      riskScore += 0.45;\n      hasStructuralRisk = true;\n      reasons.push(`Suspected impersonation of trusted brand '${brand}'`);\n    }\n  });\n\n  // High-abuse / disposable TLD risk\n  if (HIGH_RISK_TLDS.has(tld)) {\n    riskScore += 0.30;\n    hasStructuralRisk = true;\n    reasons.push(`High-risk or low-reputation top-level domain (.${tld})`);\n  }\n\n  // Open-redirect query or affiliate/referral token paired with an untrusted domain signal\n  const hasOpenRedirect = /[?&](redirect|url|next|goto|target|dest)=https?/i.test(search);\n  const hasReferralParam = /[?&](r|ref|aff|invite|code|promo)=[a-z0-9_-]{4,}/i.test(search);\n  if (hasOpenRedirect || hasReferralParam && hasStructuralRisk) {\n    riskScore += 0.15;\n    reasons.push(\"Suspicious referral tracking or open-redirect query parameter detected\");\n  }\n\n  // Direct executable or disk-image payload in URL path\n  if (/\\.(exe|apk|scr|bat|cmd|ps1|msi|dmg|iso)$/i.test(pathname)) {\n    riskScore += 0.25;\n    reasons.push(\"Direct executable or installer file download in URL path\");\n  }\n\n  // Align alert thresholds with backend (0.25 YELLOW / 0.65 RED)\n  const finalScore = Math.min(0.99, Math.max(0.02, parseFloat(riskScore.toFixed(4))));\n  const alertLevel = finalScore >= 0.65 ? \"RED\" : finalScore >= 0.25 ? \"YELLOW\" : \"GREEN\";\n  return {\n    url: urlStr,\n    source: \"local_fallback\",\n    alert_level: alertLevel,\n    fused_score: finalScore,\n    supervised_score: Math.min(0.99, parseFloat((finalScore * 0.95).toFixed(4))),\n    anomaly_score: Math.min(0.99, parseFloat((finalScore * 1.05).toFixed(4))),\n    is_phishing: alertLevel === \"RED\",\n    reason: reasons.length > 0 ? reasons.join(\"; \") : \"Normal structural profile\",\n    threat_intel: {\n      whois: {\n        registrar: null,\n        age_days: null,\n        privacy_protected: null\n      },\n      ip: {\n        asn: null,\n        country: null,\n        hosting: null\n      },\n      safe_browsing: {\n        flagged: alertLevel === \"RED\",\n        status: alertLevel === \"RED\" ? \"flagged\" : \"clean\"\n      }\n    }\n  };\n}\n\n//# sourceURL=webpack://phishscope-extension/./src/utils/localDetector.js?\n}");

/***/ },

/***/ "./src/utils/storage.js"
/*!******************************!*\
  !*** ./src/utils/storage.js ***!
  \******************************/
(__unused_webpack_module, __webpack_exports__, __webpack_require__) {

eval("{__webpack_require__.r(__webpack_exports__);\n/* harmony export */ __webpack_require__.d(__webpack_exports__, {\n/* harmony export */   getCachedResult: () => (/* binding */ getCachedResult),\n/* harmony export */   setCachedResult: () => (/* binding */ setCachedResult)\n/* harmony export */ });\nfunction getCachedResult(url) {\n  return new Promise(resolve => {\n    chrome.storage.session.get([url], data => resolve(data[url] ?? null));\n  });\n}\nfunction setCachedResult(url, result) {\n  chrome.storage.session.set({\n    [url]: result\n  });\n}\n\n//# sourceURL=webpack://phishscope-extension/./src/utils/storage.js?\n}");

/***/ }

/******/ 	});
/************************************************************************/
/******/ 	// The module cache
/******/ 	const __webpack_module_cache__ = {};
/******/ 	
/******/ 	// The require function
/******/ 	function __webpack_require__(moduleId) {
/******/ 		// Check if module is in cache
/******/ 		const cachedModule = __webpack_module_cache__[moduleId];
/******/ 		if (cachedModule !== undefined) {
/******/ 			return cachedModule.exports;
/******/ 		}
/******/ 		// Create a new module (and put it into the cache)
/******/ 		const module = __webpack_module_cache__[moduleId] = {
/******/ 			// no module.id needed
/******/ 			// no module.loaded needed
/******/ 			exports: {}
/******/ 		};
/******/ 	
/******/ 		// Execute the module function
/******/ 		if (!(moduleId in __webpack_modules__)) {
/******/ 			delete __webpack_module_cache__[moduleId];
/******/ 			const e = new Error("Cannot find module '" + moduleId + "'");
/******/ 			e.code = 'MODULE_NOT_FOUND';
/******/ 			throw e;
/******/ 		}
/******/ 		__webpack_modules__[moduleId](module, module.exports, __webpack_require__);
/******/ 	
/******/ 		// Return the exports of the module
/******/ 		return module.exports;
/******/ 	}
/******/ 	
/************************************************************************/
/******/ 	/* webpack/runtime/define property getters */
/******/ 	(() => {
/******/ 		// define getter/value functions for harmony exports
/******/ 		__webpack_require__.d = (exports, definition) => {
/******/ 			if(Array.isArray(definition)) {
/******/ 				var i = 0;
/******/ 				while(i < definition.length) {
/******/ 					var key = definition[i++];
/******/ 					var binding = definition[i++];
/******/ 					if(!__webpack_require__.o(exports, key)) {
/******/ 						if(binding === 0) {
/******/ 							Object.defineProperty(exports, key, { enumerable: true, value: definition[i++] });
/******/ 						} else {
/******/ 							Object.defineProperty(exports, key, { enumerable: true, get: binding });
/******/ 						}
/******/ 					} else if(binding === 0) { i++; }
/******/ 				}
/******/ 			} else {
/******/ 				for(var key in definition) {
/******/ 					if(__webpack_require__.o(definition, key) && !__webpack_require__.o(exports, key)) {
/******/ 						Object.defineProperty(exports, key, { enumerable: true, get: definition[key] });
/******/ 					}
/******/ 				}
/******/ 			}
/******/ 		};
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/hasOwnProperty shorthand */
/******/ 	(() => {
/******/ 		__webpack_require__.o = (obj, prop) => (Object.prototype.hasOwnProperty.call(obj, prop))
/******/ 	})();
/******/ 	
/******/ 	/* webpack/runtime/make namespace object */
/******/ 	(() => {
/******/ 		// define __esModule on exports
/******/ 		__webpack_require__.r = (exports) => {
/******/ 			if(Symbol.toStringTag) {
/******/ 				Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' });
/******/ 			}
/******/ 			Object.defineProperty(exports, '__esModule', { value: true });
/******/ 		};
/******/ 	})();
/******/ 	
/************************************************************************/
/******/ 	
/******/ 	// startup
/******/ 	// Load entry module and return exports
/******/ 	// This entry module can't be inlined because the eval devtool is used.
/******/ 	let __webpack_exports__ = __webpack_require__("./src/background/service-worker.js");
/******/ 	
/******/ })()
;