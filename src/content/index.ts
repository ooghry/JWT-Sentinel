import { extractJWTs } from '../shared/jwt';

// متغیری برای ذخیره ID اینتروال جهت متوقف کردن آن در صورت قطع ارتباط
let intervalId: number | undefined;

// Helper to send findings safely
const reportTokens = (tokens: string[], source: string, url: string) => {
  if (tokens.length === 0) return;

  // 1. بررسی زنده بودن اکستنشن
  if (!chrome.runtime?.id) {
    // اگر اکستنشن ریلود شده باشد، اینتروال را متوقف می‌کنیم تا خطا ندهد
    if (intervalId) clearInterval(intervalId);
    return;
  }

  try {
    // 2. ارسال پیام با مدیریت خطای ناهمگام (Async)
    chrome.runtime.sendMessage({
      action: 'TOKENS_FOUND',
      tokens: tokens.map(t => ({
        token: t,
        source: source,
        url: url
      }))
    }).catch(() => {
      // خطاهای ارتباطی معمولی (مثل بسته شدن پورت) را نادیده می‌گیریم
      // این خطاها معمولاً وقتی رخ می‌دهند که بک‌گراند هنوز آماده نیست
    });
  } catch (e) {
    // 3. مدیریت خطای Context Invalidated
    // اگر کانتکست نامعتبر شده باشد، اینتروال را متوقف می‌کنیم
    if (intervalId) clearInterval(intervalId);
    // console.log('Extension context invalidated. Stopping scan.');
  }
};

// 1. Scan Local/Session Storage
const scanStorage = () => {
  try {
    // LocalStorage
    Object.keys(localStorage).forEach(key => {
      const val = localStorage.getItem(key);
      if (val) reportTokens(extractJWTs(val), 'LocalStorage', window.location.href);
    });

    // SessionStorage
    Object.keys(sessionStorage).forEach(key => {
      const val = sessionStorage.getItem(key);
      if (val) reportTokens(extractJWTs(val), 'SessionStorage', window.location.href);
    });
  } catch (e) {
    // دسترسی به استوریج ممکن است در برخی iframeها بسته باشد
  }
};

// 2. Intercept Fetch for Response Bodies
const originalFetch = window.fetch;
window.fetch = async function(...args) {
  try {
    const response = await originalFetch.apply(this, args);
    
    // کلون کردن برای جلوگیری از مصرف بادی اصلی
    const clone = response.clone();
    
    clone.text().then(text => {
      const jwts = extractJWTs(text);
      if (jwts.length > 0) {
        reportTokens(jwts, 'Response Body', response.url);
      }
    }).catch(() => {});
    
    return response;
  } catch (err) {
    // اگر فچ اصلی خطا داد، همان خطا را برمی‌گردانیم تا عملکرد سایت مختل نشود
    throw err;
  }
};

// 3. Intercept XHR
const originalXHROpen = XMLHttpRequest.prototype.open;
const originalXHRSend = XMLHttpRequest.prototype.send;

XMLHttpRequest.prototype.open = function(method: string, url: string | URL, ...rest: any[]) {
  try {
    (this as any)._url = url.toString();
  } catch {}
  return originalXHROpen.apply(this, [method, url, ...rest] as any);
};

XMLHttpRequest.prototype.send = function(...args) {
  this.addEventListener('load', function() {
    try {
      if (this.responseText) {
        const jwts = extractJWTs(this.responseText);
        reportTokens(jwts, 'Response Body', (this as any)._url || window.location.href);
      }
    } catch {}
  });
  return originalXHRSend.apply(this, args);
};

// 4. Intercept WebSocket (NEW)
const OriginalWebSocket = window.WebSocket;

// تعریف کلاس Proxy برای WebSocket
// این کلاس جایگزین کلاس اصلی می‌شود تا پیام‌ها را رهگیری کند
class WSProxy extends OriginalWebSocket {
  constructor(url: string | URL, protocols?: string | string[]) {
    super(url, protocols);
    const urlString = url.toString();

    // 4.1 Intercept Outgoing Messages (SEND)
    // ذخیره متد send اصلی این اینستنس
    const originalSend = this.send;
    
    // بازنویسی متد send
    this.send = (data: string | ArrayBufferLike | Blob | ArrayBufferView) => {
      try {
        // فقط رشته‌ها را بررسی می‌کنیم (توکن‌ها معمولا string هستند)
        if (typeof data === 'string') {
           const jwts = extractJWTs(data);
           if (jwts.length > 0) {
             reportTokens(jwts, 'WebSocket', urlString);
           }
        }
      } catch (e) {
        // خطا در پردازش را نادیده می‌گیریم تا عملکرد سوکت مختل نشود
      }
      // فراخوانی متد اصلی
      return originalSend.call(this, data);
    };

    // 4.2 Intercept Incoming Messages (ONMESSAGE)
    this.addEventListener('message', (event) => {
      try {
         if (typeof event.data === 'string') {
            const jwts = extractJWTs(event.data);
            if (jwts.length > 0) {
              reportTokens(jwts, 'WebSocket', urlString);
            }
         }
      } catch (e) {}
    });
  }
}

// جایگزینی کلاس جهانی
window.WebSocket = WSProxy;

// 5. Scan DOM (Script tags)
const scanDOM = () => {
   document.querySelectorAll('script, meta').forEach(el => {
      reportTokens(extractJWTs(el.textContent || ''), 'DOM', window.location.href);
   });
};

// Init
// ذخیره ID اینتروال برای توقف در صورت بروز خطا
intervalId = window.setInterval(scanStorage, 5000); 
setTimeout(scanDOM, 1000);