import { Base64 } from 'js-base64';

/**
 * تولید ID یونیک
 */
export const generateId = (): string => {
  return crypto.randomUUID();
};

/**
 * تولید fingerprint از header و payload
 */
export const generateFingerprint = (header: any, payload: any): string => {
  const content = JSON.stringify({ header, payload });
  // استفاده از روش ساده برای browser
  return hashString(content);
};

/**
 * هش ساده برای browser
 */
export const hashString = (str: string): string => {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    const char = str.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash;
  }
  // تبدیل به hex و اضافه کردن random برای یکتایی بیشتر
  return Math.abs(hash).toString(16).padStart(8, '0') + 
         Base64.encodeURI(str.slice(0, 50)).slice(0, 12);
};

/**
 * هش payload برای مقایسه
 */
export const hashPayload = (payload: any): string => {
  return hashString(JSON.stringify(payload));
};

/**
 * استخراج دامنه از URL
 */
export const extractDomain = (url: string): string => {
  try {
    if (!url.startsWith('http')) {
      url = `https://${url}`;
    }
    return new URL(url).hostname;
  } catch {
    return url;
  }
};

/**
 * فرمت کردن تاریخ
 */
export const formatDate = (timestamp: number): string => {
  return new Date(timestamp).toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
	year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });
};

/**
 * تبدیل رشته متنی تاریخ (کپی شده) به timestamp
 * این تابع تلاش می‌کند فرمت‌های مختلف از جمله فرمت پیش‌فرض formatDate را بفهمد
 */
export const parseSmartDate = (input: string): number | null => {
  if (!input || input.trim() === '') return null;

  const cleanInput = input.trim();
  
  // تلاش اول: استاندارد جاوااسکریپت
  let date = new Date(cleanInput);
  
  // اگر نامعتبر بود و سال نداشت، سال جاری را اضافه کن (برای حالت‌های کپی شده قدیمی)
  if (isNaN(date.getTime())) {
    const currentYear = new Date().getFullYear();
    // چک کردن الگوی "Dec 31, 11:29:03 PM"
    if (/^[A-Za-z]{3}\s\d{1,2},/.test(cleanInput) && !cleanInput.includes(String(currentYear))) {
       // اضافه کردن سال بعد از ماه/روز
       // فرض بر این است که فرمت Dec 31, ... است
       const parts = cleanInput.split(',');
       if (parts.length > 1) {
         const newStr = `${parts[0]}, ${currentYear},${parts.slice(1).join(',')}`;
         date = new Date(newStr);
       }
    }
  }

  return isNaN(date.getTime()) ? null : date.getTime();
};

/**
 * فرمت کردن duration
 */
export const formatDuration = (seconds: number): string => {
  if (seconds < 60) return `${Math.floor(seconds)}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h`;
  return `${Math.floor(seconds / 86400)}d`;
};

/**
 * فرمت کردن JSON با syntax highlighting
 */
export const formatJSON = (obj: any): string => {
  try {
    return JSON.stringify(obj, null, 2);
  } catch {
    return String(obj);
  }
};

/**
 * کوتاه کردن متن
 */
export const truncate = (str: string, length: number): string => {
  if (str.length <= length) return str;
  return str.slice(0, length) + '...';
};

/**
 * تبدیل severity به رنگ
 */
export const getSeverityColor = (severity: string): string => {
  const colors: Record<string, string> = {
    critical: 'bg-red-900/50 text-red-300 border-red-700',
    high: 'bg-orange-900/50 text-orange-300 border-orange-700',
    medium: 'bg-yellow-900/50 text-yellow-300 border-yellow-700',
    low: 'bg-blue-900/50 text-blue-300 border-blue-700',
    info: 'bg-gray-700/50 text-gray-300 border-gray-600'
  };
  return colors[severity] || colors.info;
};

/**
 * تبدیل severity به آیکون
 */
export const getSeverityIcon = (severity: string): string => {
  const icons: Record<string, string> = {
    critical: '🔴',
    high: '🟠',
    medium: '🟡',
    low: '🔵',
    info: '⚪'
  };
  return icons[severity] || '⚪';
};

/**
 * تبدیل grade به رنگ
 */
export const getGradeColor = (grade: string): string => {
  const colors: Record<string, string> = {
    'A': 'text-green-400 bg-green-900/30',
    'B': 'text-blue-400 bg-blue-900/30',
    'C': 'text-yellow-400 bg-yellow-900/30',
    'D': 'text-orange-400 bg-orange-900/30',
    'F': 'text-red-400 bg-red-900/30'
  };
  return colors[grade] || colors['F'];
};

/**
 * دانلود فایل
 */
export const downloadFile = (content: string, filename: string, type: string): void => {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
};

/**
 * کپی به کلیپ‌بورد
 */
export const copyToClipboard = async (text: string): Promise<boolean> => {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
};

/**
 * مقایسه deep دو object
 */
export const deepEqual = (a: any, b: any): boolean => {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (typeof a !== 'object' || a === null || b === null) return false;
  
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  
  if (keysA.length !== keysB.length) return false;
  
  for (const key of keysA) {
    if (!keysB.includes(key)) return false;
    if (!deepEqual(a[key], b[key])) return false;
  }
  
  return true;
};

/**
 * تفاوت بین دو object
 */
export const objectDiff = (a: any, b: any): { added: string[], removed: string[], changed: string[] } => {
  const keysA = new Set(Object.keys(a || {}));
  const keysB = new Set(Object.keys(b || {}));
  
  const added = [...keysB].filter(k => !keysA.has(k));
  const removed = [...keysA].filter(k => !keysB.has(k));
  const changed = [...keysA].filter(k => keysB.has(k) && !deepEqual(a[k], b[k]));
  
  return { added, removed, changed };
};