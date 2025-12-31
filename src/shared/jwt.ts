import { Base64 } from 'js-base64';
import { IJWTHeader, ISecurityIssue, ITokenContext } from './types';


/**
 * بررسی معتبر بودن JWT با اعتبارسنجی کامل
 */
export const isJWT = (token: string): boolean => {
  if (!token || typeof token !== 'string') return false;
  
  token = token.trim();
  
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  
  try {
    const headerStr = Base64.decode(parts[0]);
    const payloadStr = Base64.decode(parts[1]);
    
    const header = JSON.parse(headerStr);
    const payload = JSON.parse(payloadStr);
    
    if (!header.alg) return false;
    if (typeof header !== 'object') return false;
    if (typeof payload !== 'object') return false;
    
    return true;
  } catch {
    return false;
  }
};

/**
 * استخراج JWT از متن
 */
export const extractJWTs = (text: string): string[] => {
  const jwtRegex = /eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g;
  const matches = text.match(jwtRegex) || [];
  return matches.filter(isJWT);
};

/**
 * دیکود کردن JWT
 */
export const decodeJWT = (token: string): { header: IJWTHeader; payload: any; signature: string } | null => {
  try {
    const [h, p, s] = token.split('.');
    return {
      header: JSON.parse(Base64.decode(h)),
      payload: JSON.parse(Base64.decode(p)),
      signature: s
    };
  } catch (e) {
    return null;
  }
};

/**
 * تحلیل کامل ریسک‌های امنیتی (بهبودیافته با Context)
 */
export const analyzeRisks = (
  header: IJWTHeader, 
  payload: any, 
  source: string,
  context?: ITokenContext // پارامتر جدید
): ISecurityIssue[] => {
  const issues: ISecurityIssue[] = [];
  const now = Date.now() / 1000;

  // ========== Algorithm Issues ==========
  
  if (header?.alg?.toLowerCase() === 'none') {
    issues.push({
      severity: 'critical',
      code: 'ALG_NONE',
      message: 'Algorithm is "none"',
      description: 'Token has no signature verification. Authentication can be completely bypassed.',
      confidence: 100,
      weight: 30
    });
  }

  if (header?.alg === 'HS256') {
    issues.push({
      severity: 'medium',
      code: 'ALG_HS256',
      message: 'Symmetric key algorithm (HS256)',
      description: 'Weak keys can be brute-forced. Consider using RS256 or ES256.',
      confidence: 70,
      weight: 8
    });
  }

  if (header?.jku) {
    issues.push({
      severity: 'critical',
      code: 'JKU_PRESENT',
      message: 'JKU header present',
      description: `JKU points to: ${header.jku}. Attacker may inject malicious key URL.`,
      confidence: 95,
      weight: 25
    });
  }

  if (header?.x5u) {
    issues.push({
      severity: 'critical',
      code: 'X5U_PRESENT',
      message: 'X5U header present',
      description: `X5U points to: ${header.x5u}. Attacker may inject malicious certificate URL.`,
      confidence: 95,
      weight: 25
    });
  }

  if (header?.jwk) {
    issues.push({
      severity: 'critical',
      code: 'JWK_EMBEDDED',
      message: 'JWK embedded in header',
      description: 'Token contains its own key. Attacker can self-sign tokens.',
      confidence: 100,
      weight: 28
    });
  }

  // ========== KID Injection ==========
  
  if (header?.kid) {
    if (header.kid.includes('/') || header.kid.includes('..') || header.kid.includes('\\')) {
      issues.push({
        severity: 'critical',
        code: 'KID_PATH_TRAVERSAL',
        message: 'KID contains path characters',
        description: `KID value "${header.kid}" may be vulnerable to path traversal.`,
        confidence: 90,
        weight: 25
      });
    }
    
    if (/['";]|--|\bOR\b|\bAND\b|\bUNION\b/i.test(header.kid)) {
      issues.push({
        severity: 'critical',
        code: 'KID_SQL_INJECTION',
        message: 'KID contains SQL injection patterns',
        description: `KID value "${header.kid}" may be vulnerable to SQL injection.`,
        confidence: 85,
        weight: 25
      });
    }
    
    if (/[|;&`$()]/.test(header.kid)) {
      issues.push({
        severity: 'critical',
        code: 'KID_CMD_INJECTION',
        message: 'KID contains command injection characters',
        description: `KID value "${header.kid}" may be vulnerable to command injection.`,
        confidence: 80,
        weight: 25
      });
    }
  }

  // ========== Expiration Issues ==========
  
  if (!payload?.exp) {
    issues.push({
      severity: 'high',
      code: 'NO_EXPIRATION',
      message: 'No expiration claim (exp)',
      description: 'Token never expires. If compromised, it can be used indefinitely.',
      confidence: 100,
      weight: 20
    });
  } else {
    // Expired Token
    if (payload.exp < now) {
      issues.push({
        severity: 'info',
        code: 'TOKEN_EXPIRED',
        message: 'Token is expired',
        description: `Token expired at ${new Date(payload.exp * 1000).toISOString()}`,
        confidence: 100,
        weight: 2
      });
    }

    // Long Expiration with iat
    if (payload.iat) {
      const lifetimeSeconds = payload.exp - payload.iat;
      if (lifetimeSeconds > 86400 * 365) {
        issues.push({
          severity: 'high',
          code: 'EXCESSIVE_LIFETIME',
          message: `Token lifetime is ${Math.floor(lifetimeSeconds / 86400)} days`,
          description: 'Excessive token lifetime significantly increases risk if compromised.',
          confidence: 95,
          weight: 18
        });
      } else if (lifetimeSeconds > 86400 * 30) {
        issues.push({
          severity: 'medium',
          code: 'LONG_LIFETIME',
          message: `Token lifetime is ${Math.floor(lifetimeSeconds / 86400)} days`,
          description: 'Long-lived tokens increase the window of attack if compromised.',
          confidence: 90,
          weight: 10
        });
      }
    } else {
      // exp بدون iat
      const distanceFromNow = payload.exp - now;
      if (distanceFromNow > 86400 * 365) {
        issues.push({
          severity: 'high',
          code: 'EXP_FAR_NO_IAT',
          message: `Expiration ${Math.floor(distanceFromNow / 86400)} days in future, no iat`,
          description: 'Token expires far in future with unknown issue time. Cannot determine actual lifetime.',
          confidence: 85,
          weight: 15
        });
      } else if (distanceFromNow > 86400 * 30) {
        issues.push({
          severity: 'medium',
          code: 'EXP_DISTANT_NO_IAT',
          message: `Expiration ${Math.floor(distanceFromNow / 86400)} days in future, no iat`,
          description: 'Long expiration without issued-at timestamp.',
          confidence: 75,
          weight: 8
        });
      }
    }
  }

  // ========== Other Claim Issues ==========

  if (!payload?.iat) {
    issues.push({
      severity: 'low',
      code: 'NO_IAT',
      message: 'No issued-at claim (iat)',
      description: 'Cannot determine when token was issued. Lifetime analysis incomplete.',
      confidence: 100,
      weight: 4
    });
  } else if (payload.iat > now + 300) {
    issues.push({
      severity: 'medium',
      code: 'FUTURE_IAT',
      message: 'Token issued in the future',
      description: `iat is ${Math.floor((payload.iat - now) / 60)} minutes in the future. Clock skew or manipulation.`,
      confidence: 90,
      weight: 10
    });
  }

  if (!payload?.aud) {
    issues.push({
      severity: 'low',
      code: 'NO_AUDIENCE',
      message: 'No audience claim (aud)',
      description: 'Token may be accepted by unintended services.',
      confidence: 100,
      weight: 4
    });
  }

  if (!payload?.iss) {
    issues.push({
      severity: 'low',
      code: 'NO_ISSUER',
      message: 'No issuer claim (iss)',
      description: 'Cannot verify token origin.',
      confidence: 100,
      weight: 4
    });
  }

  if (!payload?.jti) {
    issues.push({
      severity: 'medium',
      code: 'NO_JTI',
      message: 'No JWT ID claim (jti)',
      description: 'Token cannot be uniquely identified. Replay attacks are possible.',
      confidence: 80,
      weight: 8
    });
  }

  if (!payload?.sub) {
    issues.push({
      severity: 'info',
      code: 'NO_SUBJECT',
      message: 'No subject claim (sub)',
      description: 'Token does not identify the principal.',
      confidence: 100,
      weight: 2
    });
  }

  // ========== Storage & Cookie Issues (UPDATED) ==========
  
  if (source === 'LocalStorage') {
    issues.push({
      severity: 'high',
      code: 'STORAGE_LOCALSTORAGE',
      message: 'Stored in LocalStorage',
      description: 'Vulnerable to XSS attacks. Consider using HttpOnly cookies.',
      confidence: 100,
      weight: 15
    });
  }

  if (source === 'SessionStorage') {
    issues.push({
      severity: 'high',
      code: 'STORAGE_SESSIONSTORAGE',
      message: 'Stored in SessionStorage',
      description: 'Vulnerable to XSS attacks. Consider using HttpOnly cookies.',
      confidence: 100,
      weight: 15
    });
  }

  if (source === 'URL Parameter') {
    issues.push({
      severity: 'high',
      code: 'TOKEN_IN_URL',
      message: 'Token in URL parameter',
      description: 'Token may be leaked via referrer headers, browser history, or server logs.',
      confidence: 100,
      weight: 18
    });
  }

  // --- Cookie Flag Checks (NEW) ---
  if (source === 'Cookie' && context?.cookie) {
    if (!context.cookie.httpOnly) {
      issues.push({
        severity: 'high',
        code: 'COOKIE_NO_HTTPONLY',
        message: 'Cookie missing HttpOnly flag',
        description: 'Token stored in cookie accessible via JavaScript (XSS vulnerable).',
        confidence: 100,
        weight: 15
      });
    }

    if (!context.cookie.secure) {
      issues.push({
        severity: 'medium',
        code: 'COOKIE_NO_SECURE',
        message: 'Cookie missing Secure flag',
        description: 'Token cookie can be transmitted over unencrypted HTTP.',
        confidence: 100,
        weight: 10
      });
    }

    if (!context.cookie.sameSite || context.cookie.sameSite === 'no_restriction' || context.cookie.sameSite === 'unspecified') {
       issues.push({
        severity: 'low',
        code: 'COOKIE_WEAK_SAMESITE',
        message: `Cookie SameSite is ${context.cookie.sameSite || 'unspecified'}`,
        description: 'Weak SameSite policy may increase CSRF risk.',
        confidence: 80,
        weight: 5
      });
    }
  }

  // ========== Sensitive Data ==========
  
  const sensitiveFields = ['password', 'passwd', 'pwd', 'secret', 'api_key', 'apikey', 
                           'private_key', 'privatekey', 'credit_card', 'ssn', 'social_security'];
  
  const payloadKeys = Object.keys(payload || {}).map(k => k.toLowerCase());
  const foundSensitive = sensitiveFields.filter(f => 
    payloadKeys.some(k => k.includes(f))
  );
  
  if (foundSensitive.length > 0) {
    issues.push({
      severity: 'critical',
      code: 'SENSITIVE_DATA',
      message: 'Sensitive data in payload',
      description: `Found potentially sensitive fields: ${foundSensitive.join(', ')}`,
      confidence: 85,
      weight: 25
    });
  }

  // ========== Admin Detection ==========
  
  if (payload?.role === 'admin' || payload?.admin === true || payload?.is_admin === true || payload?.isAdmin === true) {
    issues.push({
      severity: 'info',
      code: 'ADMIN_TOKEN',
      message: 'Admin privileges detected',
      description: 'This token has administrative privileges. Handle with extra care.',
      confidence: 100,
      weight: 5
    });
  }

  return issues;
};

/**
 * محاسبه زمان باقی‌مانده تا انقضا
 */
export const getExpiryInfo = (exp: number | undefined): { 
  expired: boolean; 
  remaining: number; 
  text: string;
  color: string;
} => {
  if (!exp) {
    return { expired: false, remaining: Infinity, text: 'No expiry', color: 'text-gray-400' };
  }

  const now = Date.now() / 1000;
  const remaining = exp - now;

  if (remaining < 0) {
    return { expired: true, remaining: 0, text: 'EXPIRED', color: 'text-red-500' };
  }

  if (remaining < 60) {
    return { expired: false, remaining, text: `${Math.floor(remaining)}s`, color: 'text-red-400' };
  }

  if (remaining < 3600) {
    return { expired: false, remaining, text: `${Math.floor(remaining / 60)}m`, color: 'text-yellow-400' };
  }

  if (remaining < 86400) {
    return { expired: false, remaining, text: `${Math.floor(remaining / 3600)}h`, color: 'text-blue-400' };
  }

  return { expired: false, remaining, text: `${Math.floor(remaining / 86400)}d`, color: 'text-green-400' };
};