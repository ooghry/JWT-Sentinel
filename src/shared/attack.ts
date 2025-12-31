import { IRepeaterRequest, IRepeaterResponse } from './types';

/**
 * اجرای درخواست HTTP برای Repeater
 */
export const executeRequest = async (req: IRepeaterRequest): Promise<IRepeaterResponse> => {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 10000); // 10s timeout

  const startTime = performance.now();

  try {
    const headers = new Headers(req.headers);
    
    // اطمینان از وجود توکن اگر در هدرها نیست اما در فیلد token هست
    if (req.token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${req.token}`);
    }

    const options: RequestInit = {
      method: req.method,
      headers: headers,
      signal: controller.signal,
      mode: 'cors', // معمولاً در اکستنشن محدودیت کمتر است اما برای fetch استاندارد نیاز است
    };

    if (req.method !== 'GET' && req.method !== 'HEAD' && req.body) {
      options.body = req.body;
    }

    const response = await fetch(req.url, options);
    const endTime = performance.now();
    clearTimeout(timeoutId);

    const responseBody = await response.text();
    const responseHeaders: Record<string, string> = {};
    response.headers.forEach((val, key) => {
      responseHeaders[key] = val;
    });

    return {
      status: response.status,
      statusText: response.statusText,
      headers: responseHeaders,
      body: responseBody,
      contentType: response.headers.get('content-type') || '',
      duration: Math.round(endTime - startTime)
    };

  } catch (error: any) {
    clearTimeout(timeoutId);
    return {
      status: 0,
      statusText: 'ERROR',
      headers: {},
      body: '',
      contentType: '',
      duration: 0,
      error: error.message || 'Network Error'
    };
  }
};

/**
 * تولید هدرهای پیش‌فرض بر اساس توکن
 */
export const generateDefaultHeaders = (token: string): string => {
  return JSON.stringify({
    "Authorization": `Bearer ${token}`,
    "Content-Type": "application/json",
    "Accept": "application/json"
  }, null, 2);
};