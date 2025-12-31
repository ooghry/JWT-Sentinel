import { ITokenData, IPayloadDiff, IClaimChange, ISecurityIssue } from './types';
import { deepEqual } from './utils';

/**
 * مقایسه دو payload و تولید diff
 */
export const diffPayloads = (tokenA: ITokenData, tokenB: ITokenData): IPayloadDiff => {
  const payloadA = tokenA.payload;
  const payloadB = tokenB.payload;
  
  const keysA = new Set(Object.keys(payloadA));
  const keysB = new Set(Object.keys(payloadB));
  
  const addedClaims = [...keysB].filter(k => !keysA.has(k));
  const removedClaims = [...keysA].filter(k => !keysB.has(k));
  const changedClaims: IClaimChange[] = [];
  const unchangedClaims: string[] = [];

  // Claims که در هر دو هستند
  const commonKeys = [...keysA].filter(k => keysB.has(k));
  
  commonKeys.forEach(key => {
    if (deepEqual(payloadA[key], payloadB[key])) {
      unchangedClaims.push(key);
    } else {
      const change: IClaimChange = {
        claim: key,
        oldValue: payloadA[key],
        newValue: payloadB[key],
        changeType: typeof payloadA[key] !== typeof payloadB[key] ? 'type' :
                    (typeof payloadA[key] === 'object' ? 'structure' : 'value'),
        isSuspicious: false
      };

      // بررسی تغییرات مشکوک
      if (key === 'role' || key === 'roles' || key === 'admin' || key === 'permissions') {
        change.isSuspicious = true;
        change.reason = 'Privilege-related claim changed';
      }
      if (key === 'sub' || key === 'user_id' || key === 'userId') {
        change.isSuspicious = true;
        change.reason = 'Subject/user identity changed';
      }
      if (key === 'iss') {
        change.isSuspicious = true;
        change.reason = 'Token issuer changed';
      }

      changedClaims.push(change);
    }
  });

  // تعیین mutable و immutable claims
  const mutableClaims = ['exp', 'iat', 'nbf', 'jti', 'nonce'];
  const immutableClaims = ['iss', 'sub', 'aud', 'azp'];

  // محاسبه diffScore
  const totalClaims = Math.max(keysA.size, keysB.size);
  const changedCount = addedClaims.length + removedClaims.length + changedClaims.length;
  const diffScore = totalClaims > 0 ? Math.round((changedCount / totalClaims) * 100) : 0;

  return {
    tokenA: tokenA.id,
    tokenB: tokenB.id,
    addedClaims,
    removedClaims,
    changedClaims,
    unchangedClaims,
    mutableClaims: changedClaims.filter(c => mutableClaims.includes(c.claim)).map(c => c.claim),
    immutableClaims: changedClaims.filter(c => immutableClaims.includes(c.claim)).map(c => c.claim),
    diffScore
  };
};

/**
 * تشخیص تغییرات privilege
 */
export const detectPrivilegeChanges = (diff: IPayloadDiff): ISecurityIssue[] => {
  const issues: ISecurityIssue[] = [];

  // تغییر در claims حساس
  diff.changedClaims.forEach(change => {
    if (change.isSuspicious) {
      issues.push({
        severity: 'high',
        code: 'DIFF_SUSPICIOUS_CHANGE',
        message: `Suspicious change in ${change.claim}`,
        description: change.reason,
        confidence: 85,
        weight: 15
      });
    }
  });

  // تغییر در immutable claims
  if (diff.immutableClaims.length > 0) {
    issues.push({
      severity: 'high',
      code: 'DIFF_IMMUTABLE_CHANGE',
      message: `Immutable claims changed: ${diff.immutableClaims.join(', ')}`,
      description: 'Claims that should not change have been modified',
      confidence: 90,
      weight: 18
    });
  }

  // اضافه شدن privilege claims
  const privilegeAdditions = diff.addedClaims.filter(c => 
    ['admin', 'role', 'roles', 'permissions', 'scope', 'scopes'].includes(c.toLowerCase())
  );
  if (privilegeAdditions.length > 0) {
    issues.push({
      severity: 'medium',
      code: 'DIFF_PRIVILEGE_ADDED',
      message: `Privilege claims added: ${privilegeAdditions.join(', ')}`,
      description: 'New privilege-related claims detected',
      confidence: 80,
      weight: 12
    });
  }

  return issues;
};

/**
 * تحلیل الگوی استفاده از توکن
 */
export const analyzeUsagePattern = (tokens: ITokenData[]): {
  isStable: boolean;
  rotationRate: number;
  avgLifespan: number;
  peakUsageHour: number;
  suspiciousPatterns: string[];
} => {
  if (tokens.length === 0) {
    return {
      isStable: true,
      rotationRate: 0,
      avgLifespan: 0,
      peakUsageHour: 0,
      suspiciousPatterns: []
    };
  }

  const suspiciousPatterns: string[] = [];

  // محاسبه rotation rate
  const uniqueFingerprints = new Set(tokens.map(t => t.fingerprint)).size;
  const rotationRate = tokens.length > 1 ? uniqueFingerprints / tokens.length : 0;

  // محاسبه میانگین عمر
  const lifespans = tokens
    .filter(t => t.payload.exp && t.payload.iat)
    .map(t => t.payload.exp - t.payload.iat);
  const avgLifespan = lifespans.length > 0 
    ? lifespans.reduce((a, b) => a + b, 0) / lifespans.length 
    : 0;

  // پیدا کردن ساعت اوج استفاده
  const hourCounts = new Array(24).fill(0);
  tokens.forEach(t => {
    const hour = new Date(t.timestamp).getHours();
    hourCounts[hour]++;
  });
  const peakUsageHour = hourCounts.indexOf(Math.max(...hourCounts));

  // تشخیص الگوهای مشکوک
  
  // استفاده در ساعات غیرمعمول
  const nightUsage = tokens.filter(t => {
    const hour = new Date(t.timestamp).getHours();
    return hour >= 0 && hour < 6;
  });
  if (nightUsage.length > tokens.length * 0.3) {
    suspiciousPatterns.push('High usage during night hours (00:00-06:00)');
  }

  // استفاده سریع متوالی
  const sortedByTime = [...tokens].sort((a, b) => a.timestamp - b.timestamp);
  for (let i = 1; i < sortedByTime.length; i++) {
    const gap = sortedByTime[i].timestamp - sortedByTime[i-1].timestamp;
    if (gap < 100) { // کمتر از 100ms
      suspiciousPatterns.push('Rapid successive requests detected');
      break;
    }
  }

  // استفاده از چند دامنه
  const uniqueDomains = new Set(tokens.map(t => t.domain)).size;
  if (uniqueDomains > 3) {
    suspiciousPatterns.push(`Token used across ${uniqueDomains} different domains`);
  }

  const isStable = rotationRate < 0.3 && suspiciousPatterns.length === 0;

  return {
    isStable,
    rotationRate: Math.round(rotationRate * 100) / 100,
    avgLifespan: Math.round(avgLifespan),
    peakUsageHour,
    suspiciousPatterns
  };
};

/**
 * تشخیص noise و false positives
 */
export const assessConfidence = (
  issue: ISecurityIssue,
  token: ITokenData,
  allTokens: ITokenData[]
): number => {
  let confidence = issue.confidence;

  // کاهش confidence برای internal domains
  const internalPatterns = ['localhost', '127.0.0.1', '.local', '.internal', '.dev'];
  if (internalPatterns.some(p => token.domain.includes(p))) {
    confidence *= 0.7; // 30% کاهش
  }

  // کاهش برای توکن‌های تستی
  if (token.payload.env === 'test' || 
      token.payload.environment === 'development' ||
      token.domain.includes('test') ||
      token.domain.includes('staging')) {
    confidence *= 0.6;
  }

  // افزایش برای توکن‌های production
  if (token.payload.env === 'production' || 
      token.payload.environment === 'production') {
    confidence *= 1.2;
  }

  // کاهش برای issues رایج که ممکن است by design باشند
  if (issue.code === 'NO_JTI' && allTokens.length < 5) {
    confidence *= 0.5; // JTI ممکن است عمداً نباشد
  }

  // اطمینان بین 0 تا 100
  return Math.min(100, Math.max(0, Math.round(confidence)));
};

/**
 * فیلتر کردن issues با confidence پایین
 */
export const filterLowConfidenceIssues = (
  issues: ISecurityIssue[],
  minConfidence: number = 50
): ISecurityIssue[] => {
  return issues.filter(i => i.confidence >= minConfidence);
};

/**
 * اولویت‌بندی issues
 */
export const prioritizeIssues = (issues: ISecurityIssue[]): ISecurityIssue[] => {
  return [...issues].sort((a, b) => {
    // اول severity
    const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    if (severityOrder[a.severity] !== severityOrder[b.severity]) {
      return severityOrder[a.severity] - severityOrder[b.severity];
    }
    
    // بعد confidence
    if (a.confidence !== b.confidence) {
      return b.confidence - a.confidence;
    }
    
    // بعد weight
    return b.weight - a.weight;
  });
};