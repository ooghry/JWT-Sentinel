import { Base64 } from 'js-base64';
import { IJWTHeader, ISecurityIssue, ITokenContext } from './types';

/**
 * اینترفیس برای خروجی دیکودر تا تایپ‌اسکریپت مطمئن شود فیلدها وجود دارند
 */
export interface IDecodedJWT {
  header: IJWTHeader;
  payload: any;
  signature: string;
  tokenType: 'JWS' | 'JWE';
}

/**
 * بررسی معتبر بودن JWT (JWS or JWE) با اعتبارسنجی ساختار
 */
export const isJWT = (token: string): boolean => {
  if (!token || typeof token !== 'string') return false;
  
  token = token.trim();
  
  const parts = token.split('.');
  
  // JWS = 3 parts (Header.Payload.Signature)
  // JWE = 5 parts (Header.EncryptedKey.IV.Ciphertext.AuthenticationTag)
  if (parts.length !== 3 && parts.length !== 5) return false;
  
  try {
    const headerStr = Base64.decode(parts[0]);
    const header = JSON.parse(headerStr);
    
    if (!header.alg) return false;
    if (typeof header !== 'object') return false;
    
    // For JWS, payload is JSON
    if (parts.length === 3) {
      const payloadStr = Base64.decode(parts[1]);
      JSON.parse(payloadStr); 
    }
    
    if (parts.length === 5 && !header.enc) {
      return false;
    }
    
    return true;
  } catch {
    return false;
  }
};

/**
 * استخراج JWT و JWE از متن
 */
export const extractJWTs = (text: string): string[] => {
  const jwtRegex = /eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*(\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*)?/g;
  const matches = text.match(jwtRegex) || [];
  return [...new Set(matches)].filter(isJWT);
};

/**
 * دیکود کردن JWT/JWE
 */
export const decodeJWT = (token: string): IDecodedJWT | null => {
  try {
    const parts = token.split('.');
    const header = JSON.parse(Base64.decode(parts[0]));

    if (parts.length === 3) {
      // JWS (Signed)
      const payload = JSON.parse(Base64.decode(parts[1]));
      return {
        tokenType: 'JWS',
        header,
        payload,
        signature: parts[2]
      };
    } else if (parts.length === 5) {
      // JWE (Encrypted)
      return {
        tokenType: 'JWE',
        header,
        payload: { 
          _encrypted: true, 
          message: 'This is a JWE (Encrypted Token). Payload is not visible without the private key.' 
        },
        signature: parts[4] 
      };
    }
    return null;
  } catch (e) {
    return null;
  }
};

/**
 * تحلیل کامل ریسک‌های امنیتی با Adaptive Severity و Standards Mapping
 */
export const analyzeRisks = (
  header: IJWTHeader, 
  payload: any, 
  source: string,
  context?: ITokenContext
): ISecurityIssue[] => {
  const issues: ISecurityIssue[] = [];
  const now = Date.now() / 1000;
  
  const isJWE = payload && payload._encrypted === true;

  // ========== JWE Specific Checks ==========
  if (isJWE) {
    issues.push({
      severity: 'info',
      code: 'TOKEN_TYPE_JWE',
      message: 'Token is Encrypted (JWE)',
      description: 'Payload is encrypted and hidden.',
      confidence: 100,
      weight: 0,
      standards: { asvs: ['V6.2.1'], jwtBcp: ['Encryption'] }
    });

    if (!header.enc) {
      issues.push({
        severity: 'high',
        code: 'JWE_NO_ENC',
        message: 'Missing "enc" header',
        description: 'JWE must specify the content encryption algorithm.',
        confidence: 100,
        weight: 15,
        standards: { asvs: ['V6.2.1'], jwtBcp: ['Encryption Algorithm'] }
      });
    }

    if (header.alg === 'RSA1_5') {
      issues.push({
        severity: 'high',
        code: 'JWE_ALG_RSA1_5',
        message: 'Weak Key Encryption (RSA1_5)',
        description: 'RSA1_5 is vulnerable to attacks (Bleichenbacher). Use RSA-OAEP instead.',
        confidence: 95,
        weight: 20,
        standards: { asvs: ['V6.1.2'], jwtBcp: ['Cryptographic Algorithms'] }
      });
    }
  }

  // ========== General Algorithm Issues ==========
  if (header?.alg?.toLowerCase() === 'none') {
    issues.push({
      severity: 'critical',
      code: 'ALG_NONE',
      message: 'Algorithm is "none"',
      description: 'Authentication can be completely bypassed.',
      confidence: 100,
      weight: 30,
      standards: { asvs: ['V2.1.5', 'V6.1.2'], jwtBcp: ['Algorithm Verification'] }
    });
  }

  if (header?.alg === 'HS256' && !isJWE) {
    issues.push({
      severity: 'medium',
      code: 'ALG_HS256',
      message: 'Symmetric key algorithm (HS256)',
      description: 'Weak keys can be brute-forced. RS256 or ES256 is recommended.',
      confidence: 70,
      weight: 8,
      standards: { asvs: ['V6.1.4'], jwtBcp: ['Cryptographic Algorithms'] }
    });
  }

  // ========== Injection Risks ==========
  if (header?.jku) {
    issues.push({ 
      severity: 'critical', 
      code: 'JKU_PRESENT', 
      message: 'JKU header present', 
      description: `JKU points to: ${header.jku}. Ensure server validates this URL against a whitelist.`, 
      confidence: 95, 
      weight: 25,
      standards: { asvs: ['V6.2.4'], jwtBcp: ['Untrusted Header Parameters'] }
    });
  }
  if (header?.x5u) {
    issues.push({ 
      severity: 'critical', 
      code: 'X5U_PRESENT', 
      message: 'X5U header present', 
      description: `X5U points to: ${header.x5u}. Ensure server validates this URL.`, 
      confidence: 95, 
      weight: 25,
      standards: { asvs: ['V6.2.4'], jwtBcp: ['Untrusted Header Parameters'] }
    });
  }
  if (header?.jwk) {
    issues.push({ 
      severity: 'critical', 
      code: 'JWK_EMBEDDED', 
      message: 'JWK embedded in header', 
      description: 'Token contains its own key. Attackers may forge tokens using their own JWK.', 
      confidence: 100, 
      weight: 28,
      standards: { asvs: ['V6.2.4'], jwtBcp: ['Untrusted Header Parameters'] }
    });
  }

  // ========== Adaptive KID Analysis ==========
  if (header?.kid) {
    const kid = header.kid;

    // 1. Explicit Traversal Patterns (CRITICAL)
    if (/(\.\.\/|\.\.\\|%2e%2e|%2f|%5c)/i.test(kid)) {
      issues.push({ 
        severity: 'critical', 
        code: 'KID_PATH_TRAVERSAL', 
        message: 'KID contains path traversal patterns', 
        description: 'Evidence of directory traversal attempt (e.g., ../).',
        confidence: 95, 
        weight: 30,
        standards: { asvs: ['V6.2.4', 'V5.3.1'], jwtBcp: ['Secure Key Resolution'] }
      });
    }
    // 2. Command/SQL Injection Chars (CRITICAL)
    else if (/['";]|\bOR\b|\bAND\b|\bUNION\b/i.test(kid) || /[|;&`$()]/.test(kid)) {
      issues.push({ 
        severity: 'critical', 
        code: 'KID_INJECTION', 
        message: 'KID contains injection patterns', 
        description: 'Potential SQL or Command Injection in KID parameter.',
        confidence: 85, 
        weight: 25,
        standards: { asvs: ['V5.3.1'], jwtBcp: ['Untrusted Header Parameters'] }
      });
    }
    // 3. Path Separators without Traversal (HIGH)
    else if (/[/\\]/.test(kid)) {
      issues.push({ 
        severity: 'high', 
        code: 'KID_PATH_CHARS', 
        message: 'KID contains path separators', 
        description: 'Contains / or \\ but no explicit traversal. Risk of file system misuse.',
        confidence: 70, 
        weight: 15,
        standards: { asvs: ['V6.2.4'], jwtBcp: ['Secure Key Resolution'] }
      });
    }
    // 4. Unsafe Base64 Characters (MEDIUM)
    else if (/[+=]/.test(kid)) {
      issues.push({ 
        severity: 'medium', 
        code: 'KID_UNSAFE_CHARS', 
        message: 'KID contains unsafe URL characters', 
        description: 'Contains + or = which might cause issues in URL or file parsers.',
        confidence: 60, 
        weight: 10,
        standards: { asvs: ['V5.3.1'], jwtBcp: ['Untrusted Header Parameters'] }
      });
    }
  }

  // ========== Payload Checks (JWS Only) ==========
  if (!isJWE) {
    if (!payload?.exp) {
      issues.push({ 
        severity: 'high', 
        code: 'NO_EXPIRATION', 
        message: 'No expiration claim (exp)', 
        description: 'Token never expires.', 
        confidence: 100, 
        weight: 20,
        standards: { asvs: ['V2.3.1'], jwtBcp: ['Token Expiration'] }
      });
    } else {
      if (payload.exp < now) {
        issues.push({ 
          severity: 'info', 
          code: 'TOKEN_EXPIRED', 
          message: 'Token is expired', 
          description: `Token expired at ${new Date(payload.exp * 1000).toISOString()}`, 
          confidence: 100, 
          weight: 2,
          standards: { asvs: ['V2.3.1'], jwtBcp: ['Token Validation'] }
        });
      }
      if (payload.iat && (payload.exp - payload.iat > 86400 * 365)) {
        issues.push({ 
          severity: 'high', 
          code: 'EXCESSIVE_LIFETIME', 
          message: 'Excessive token lifetime', 
          description: '> 1 year lifetime', 
          confidence: 95, 
          weight: 18,
          standards: { asvs: ['V2.3.4'], jwtBcp: ['Token Expiration'] }
        });
      }
    }

    if (!payload?.iat) {
        issues.push({ 
            severity: 'low', 
            code: 'NO_IAT', 
            message: 'No issued-at claim (iat)', 
            confidence: 100, 
            weight: 4,
            standards: { asvs: ['V2.3.1'], jwtBcp: ['Token Validation'] }
        });
    } else if (payload.iat > now + 300) {
        issues.push({ 
            severity: 'medium', 
            code: 'FUTURE_IAT', 
            message: 'Token issued in the future', 
            confidence: 90, 
            weight: 10,
            standards: { asvs: ['V2.2.1'], jwtBcp: ['Token Validation'] }
        });
    }

    if (!payload?.aud) issues.push({ severity: 'low', code: 'NO_AUDIENCE', message: 'No audience claim (aud)', confidence: 100, weight: 4, standards: { asvs: ['V2.1.6'], jwtBcp: ['Audience Check'] } });
    if (!payload?.iss) issues.push({ severity: 'low', code: 'NO_ISSUER', message: 'No issuer claim (iss)', confidence: 100, weight: 4, standards: { asvs: ['V2.1.7'], jwtBcp: ['Issuer Check'] } });
    if (!payload?.jti) issues.push({ severity: 'medium', code: 'NO_JTI', message: 'No JWT ID claim (jti)', confidence: 80, weight: 8, standards: { asvs: ['V2.3.2'], jwtBcp: ['Token Replay Prevention'] } });

    const sensitiveFields = ['password', 'passwd', 'pwd', 'secret', 'api_key', 'private_key', 'credit_card', 'ssn'];
    const payloadKeys = Object.keys(payload || {}).map(k => k.toLowerCase());
    const foundSensitive = sensitiveFields.filter(f => payloadKeys.some(k => k.includes(f)));
    if (foundSensitive.length > 0) {
      issues.push({ 
          severity: 'critical', 
          code: 'SENSITIVE_DATA', 
          message: 'Sensitive data in payload', 
          description: `Fields: ${foundSensitive.join(', ')}`, 
          confidence: 85, 
          weight: 25,
          standards: { asvs: ['V3.3.1', 'V2.1.5'], jwtBcp: ['Private Claims'] }
      });
    }

    if (payload?.role === 'admin' || payload?.admin === true || payload?.is_admin === true || payload?.isAdmin === true) {
      issues.push({ 
          severity: 'info', 
          code: 'ADMIN_TOKEN', 
          message: 'Admin privileges detected', 
          confidence: 100, 
          weight: 5,
          standards: { asvs: ['V4.1.1'], jwtBcp: ['Claims Validation'] }
      });
    }
  }

  // ========== Storage & Cookie Issues ==========
  if (source === 'LocalStorage') issues.push({ severity: 'high', code: 'STORAGE_LOCALSTORAGE', message: 'Stored in LocalStorage', confidence: 100, weight: 15, standards: { asvs: ['V3.3.2'], jwtBcp: ['Browser Security'] } });
  if (source === 'SessionStorage') issues.push({ severity: 'high', code: 'STORAGE_SESSIONSTORAGE', message: 'Stored in SessionStorage', confidence: 100, weight: 15, standards: { asvs: ['V3.3.2'], jwtBcp: ['Browser Security'] } });
  if (source === 'URL Parameter') issues.push({ severity: 'high', code: 'TOKEN_IN_URL', message: 'Token in URL parameter', confidence: 100, weight: 18, standards: { asvs: ['V3.3.3'], jwtBcp: ['Browser Security'] } });

  if (source === 'Cookie' && context?.cookie) {
    if (!context.cookie.httpOnly) issues.push({ severity: 'high', code: 'COOKIE_NO_HTTPONLY', message: 'Cookie missing HttpOnly flag', confidence: 100, weight: 15, standards: { asvs: ['V3.4.1'], jwtBcp: ['Browser Security'] } });
    if (!context.cookie.secure) issues.push({ severity: 'medium', code: 'COOKIE_NO_SECURE', message: 'Cookie missing Secure flag', confidence: 100, weight: 10, standards: { asvs: ['V3.4.1'], jwtBcp: ['Browser Security'] } });
    if (!context.cookie.sameSite || context.cookie.sameSite === 'no_restriction' || context.cookie.sameSite === 'unspecified') {
       issues.push({ severity: 'low', code: 'COOKIE_WEAK_SAMESITE', message: `Cookie SameSite is ${context.cookie.sameSite || 'unspecified'}`, confidence: 80, weight: 5, standards: { asvs: ['V3.4.1'], jwtBcp: ['Browser Security'] } });
    }
  }

  return issues;
};

export const getExpiryInfo = (exp: number | undefined): { expired: boolean; remaining: number; text: string; color: string; } => {
  if (!exp) return { expired: false, remaining: Infinity, text: 'No expiry', color: 'text-gray-400' };
  const now = Date.now() / 1000;
  const remaining = exp - now;
  if (remaining < 0) return { expired: true, remaining: 0, text: 'EXPIRED', color: 'text-red-500' };
  if (remaining < 60) return { expired: false, remaining, text: `${Math.floor(remaining)}s`, color: 'text-red-400' };
  if (remaining < 3600) return { expired: false, remaining, text: `${Math.floor(remaining / 60)}m`, color: 'text-yellow-400' };
  if (remaining < 86400) return { expired: false, remaining, text: `${Math.floor(remaining / 3600)}h`, color: 'text-blue-400' };
  return { expired: false, remaining, text: `${Math.floor(remaining / 86400)}d`, color: 'text-green-400' };
};