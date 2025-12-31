import { decodeJWT, analyzeRisks, extractJWTs } from '../shared/jwt';
import { analyzeClaimSemantics, semanticToSecurityIssues } from '../shared/semantics';
import { calculateRiskScore } from '../shared/scoring';
import { correlationEngine } from '../shared/correlation';
import { generateFingerprint, generateId, extractDomain } from '../shared/utils';
import { ITokenData, TokenSource } from '../shared/types';

// بارگذاری وضعیت قبلی در شروع کار
chrome.storage.local.get(['jwt_state'], (result) => {
  if (result.jwt_state) {
    try {
      correlationEngine.import(result.jwt_state);
      console.log('[JWT Sentinel] State restored successfully');
    } catch (e) {
      console.error('[JWT Sentinel] Failed to restore state', e);
    }
  }
});

// ذخیره وضعیت (Debounced)
let saveTimeout: any;
const saveState = () => {
  clearTimeout(saveTimeout);
  saveTimeout = setTimeout(() => {
    const state = correlationEngine.export();
    chrome.storage.local.set({ jwt_state: state });
  }, 1000);
};

// پردازشگر مرکزی توکن
const processToken = (raw: string, source: TokenSource, url: string, method: string) => {
  const decoded = decodeJWT(raw);
  if (!decoded) return;

  const { header, payload, signature } = decoded;
  const domain = extractDomain(url);

  // 1. تحلیل معنایی و Context
  const claimAnalysis = analyzeClaimSemantics(payload, header, domain);

  // 2. تحلیل ریسک (Static + Semantic)
  const staticRisks = analyzeRisks(header, payload, source);
  const semanticRisks = semanticToSecurityIssues(claimAnalysis);
  const allIssues = [...staticRisks, ...semanticRisks];

  // 3. محاسبه امتیاز ریسک اولیه
  const riskScore = calculateRiskScore(allIssues, claimAnalysis, source);

  // 4. ساخت آبجکت توکن
  const tokenData: ITokenData = {
    id: generateId(),
    raw,
    fingerprint: generateFingerprint(header, payload),
    header,
    payload,
    signature,
    domain,
    url,
    method,
    timestamp: Date.now(),
    source,
    securityIssues: allIssues,
    riskScore,
    claimAnalysis,
    timeline: { // مقادیر اولیه، توسط engine آپدیت می‌شود
      firstSeen: Date.now(),
      lastSeen: Date.now(),
      usageCount: 1,
      seenInSources: [source],
      seenInUrls: [url],
	urlHistory: [
		{
		  url,
		  timestamp: Date.now(),
		  source
		}
	],
      isRotated: false,
      rotationHistory: [],
      lifespanAnalysis: {} as any
    }
  };

  // 5. ارسال به Correlation Engine
  const { isNew } = correlationEngine.addToken(tokenData);

  // اگر توکن تکراری بود، فقط timeline را آپدیت می‌کنیم و ذخیره می‌کنیم
  if (!isNew) {
    saveState();
    return;
  }

  // ذخیره نهایی
  saveState();
  
  // نوتیفیکیشن برای موارد خطرناک
  if (tokenData.riskScore.grade === 'F' || tokenData.riskScore.grade === 'D') {
    chrome.action.setBadgeText({ text: '!' });
    chrome.action.setBadgeBackgroundColor({ color: '#EF4444' });
  }
};

// ========== Listeners ==========

// 1. Headers
chrome.webRequest.onBeforeSendHeaders.addListener(
  (details) => {
    const authHeader = details.requestHeaders?.find(h => h.name.toLowerCase() === 'authorization');
    if (authHeader?.value?.startsWith('Bearer ')) {
      processToken(authHeader.value.split(' ')[1], 'Header', details.url, details.method);
    }
    details.requestHeaders?.forEach(h => {
      if (h.value && extractJWTs(h.value).length > 0) {
        extractJWTs(h.value).forEach(t => processToken(t, 'Header', details.url, details.method));
      }
    });
  },
  { urls: ["<all_urls>"] },
  ["requestHeaders"]
);

// 2. URL & Body (ساده شده برای brevity)
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    // URL Params
    const urlObj = new URL(details.url);
    urlObj.searchParams.forEach(val => {
      extractJWTs(val).forEach(t => processToken(t, 'URL Parameter', details.url, details.method));
    });

    // Body scan would go here (similar to v2 but calling processToken)
  },
  { urls: ["<all_urls>"] },
  ["requestBody"]
);

// 3. Cookies
chrome.cookies.onChanged.addListener((change) => {
  if (!change.removed) {
    extractJWTs(change.cookie.value).forEach(t => {
      processToken(t, 'Cookie', change.cookie.domain, 'COOKIE');
    });
  }
});

// 4. Messages
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.action === 'GET_DATA') {
    const data = correlationEngine.export();
    sendResponse(data);
  }
  
  if (msg.action === 'CLEAR_ALL') {
    correlationEngine.clear();
    saveState();
    chrome.action.setBadgeText({ text: '' });
    sendResponse({ success: true });
  }
  
  // Handling content script findings
  if (msg.action === 'TOKENS_FOUND') {
    msg.tokens.forEach((t: any) => {
      processToken(t.token, t.source, t.url || sender.tab?.url, 'UNKNOWN');
    });
  }

  return true;
});