import { ISecurityIssue, IRiskScore, ITokenData, IClaimAnalysis } from './types';

/**
 * وزن‌های severity برای محاسبه score
 */
const SEVERITY_WEIGHTS: Record<string, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 1
};

/**
 * محاسبه Risk Score کامل
 */
export const calculateRiskScore = (
  issues: ISecurityIssue[],
  _claimAnalysis: IClaimAnalysis,
  _source: string,
  correlationFactor: number = 0
): IRiskScore => {
  let total = 0;
  const breakdown = {
    algorithm: 0,
    claims: 0,
    storage: 0,
    semantics: 0,
    expiration: 0,
    correlation: 0
  };

  // شمارش severity ها
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  // محاسبه از issues
  issues.forEach(issue => {
    const weight = issue.weight || SEVERITY_WEIGHTS[issue.severity] || 1;
    const confidenceMultiplier = issue.confidence / 100;
    const score = weight * confidenceMultiplier;

    // دسته‌بندی
    if (issue.code.startsWith('ALG_') || issue.code.includes('KEY') || issue.code.includes('JWK')) {
      breakdown.algorithm += score;
    } else if (issue.code.includes('EXP') || issue.code.includes('IAT') || issue.code.includes('LIFETIME')) {
      breakdown.expiration += score;
    } else if (issue.code.includes('STORAGE') || issue.code.includes('URL')) {
      breakdown.storage += score;
    } else if (issue.code.includes('PRIVILEGE') || issue.code.includes('SCOPE') || issue.code.includes('WILDCARD')) {
      breakdown.semantics += score;
    } else {
      breakdown.claims += score;
    }

    // شمارش
    if (issue.severity === 'critical') criticalCount++;
    else if (issue.severity === 'high') highCount++;
    else if (issue.severity === 'medium') mediumCount++;
    else if (issue.severity === 'low') lowCount++;
  });

  // اضافه کردن correlation factor
  breakdown.correlation = correlationFactor;

  // محاسبه total
  total = Object.values(breakdown).reduce((a, b) => a + b, 0);

  // نرمال‌سازی به 0-100
  total = Math.min(100, total);

  // محاسبه grade
  let grade: 'A' | 'B' | 'C' | 'D' | 'F';
  if (total <= 10) grade = 'A';
  else if (total <= 25) grade = 'B';
  else if (total <= 50) grade = 'C';
  else if (total <= 75) grade = 'D';
  else grade = 'F';

  return {
    total: Math.round(total),
    breakdown,
    grade,
    criticalCount,
    highCount,
    mediumCount,
    lowCount
  };
};

/**
 * محاسبه امتیاز correlation (توکن‌های مرتبط)
 */
export const calculateCorrelationScore = (
  jtiReuse: boolean,
  crossDomainUsage: boolean,
  usedAfterExpiry: boolean,
  echoDetected: boolean,
  multipleEndpoints: number
): number => {
  let score = 0;

  if (jtiReuse) score += 20;
  if (crossDomainUsage) score += 15;
  if (usedAfterExpiry) score += 25;
  if (echoDetected) score += 10;
  if (multipleEndpoints > 3) score += 5;
  if (multipleEndpoints > 10) score += 10;

  return Math.min(50, score);
};

/**
 * رتبه‌بندی توکن‌ها بر اساس risk score
 */
export const rankTokensByRisk = (tokens: ITokenData[]): ITokenData[] => {
  return [...tokens].sort((a, b) => {
    // اول بر اساس total score
    if (b.riskScore.total !== a.riskScore.total) {
      return b.riskScore.total - a.riskScore.total;
    }
    // بعد بر اساس تعداد critical
    if (b.riskScore.criticalCount !== a.riskScore.criticalCount) {
      return b.riskScore.criticalCount - a.riskScore.criticalCount;
    }
    // بعد بر اساس تعداد high
    return b.riskScore.highCount - a.riskScore.highCount;
  });
};

/**
 * تولید خلاصه risk
 */
export const generateRiskSummary = (tokens: ITokenData[]): {
  averageScore: number;
  maxScore: number;
  criticalTokens: number;
  gradeDistribution: Record<string, number>;
} => {
  if (tokens.length === 0) {
    return {
      averageScore: 0,
      maxScore: 0,
      criticalTokens: 0,
      gradeDistribution: { A: 0, B: 0, C: 0, D: 0, F: 0 }
    };
  }

  const scores = tokens.map(t => t.riskScore.total);
  const averageScore = scores.reduce((a, b) => a + b, 0) / scores.length;
  const maxScore = Math.max(...scores);
  const criticalTokens = tokens.filter(t => t.riskScore.criticalCount > 0).length;

  const gradeDistribution: Record<string, number> = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  tokens.forEach(t => {
    gradeDistribution[t.riskScore.grade]++;
  });

  return {
    averageScore: Math.round(averageScore),
    maxScore,
    criticalTokens,
    gradeDistribution
  };
};