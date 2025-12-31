import { 
  IClaimAnalysis, 
  IStandardClaimStatus, 
  ISemanticIssue, 
  IPrivilegeAnalysis,
  IContextValidation,
  IClaimCoverage,
  ISecurityIssue,
  IOIDCAnalysis,
  ITokenBindingAnalysis
} from './types';

/**
 * Claimهای استاندارد JWT
 */
const STANDARD_CLAIMS = ['iss', 'sub', 'aud', 'exp', 'nbf', 'iat', 'jti'];

/**
 * Claimهای توصیه‌شده
 */
const RECOMMENDED_CLAIMS = ['iss', 'sub', 'aud', 'exp', 'iat'];

/**
 * الگوهای privilege خطرناک
 */
const DANGEROUS_PRIVILEGE_PATTERNS = [
  { pattern: /^\*$/, description: 'Full wildcard access' },
  { pattern: /^admin:\*$/, description: 'Admin wildcard' },
  { pattern: /^root$/i, description: 'Root access' },
  { pattern: /^superuser$/i, description: 'Superuser access' },
  { pattern: /\*:\*/, description: 'Double wildcard' },
  { pattern: /^system$/i, description: 'System level access' },
];

/**
 * تحلیل کامل Claims
 * این تابع اصلی است که همه تحلیل‌ها را مدیریت می‌کند.
 * اگر توکن JWE باشد، مقادیر پیش‌فرض بی‌خطر برمی‌گرداند.
 */
export const analyzeClaimSemantics = (
  payload: any,
  header: any,
  domain: string
): IClaimAnalysis => {
  // Check if encrypted (JWE)
  const isJWE = payload && payload._encrypted === true;

  if (isJWE) {
    // Return empty/safe analysis for JWE because we cannot see the payload
    return {
      standardClaims: {
        iss: { present: false, valid: true, issues: [] },
        sub: { present: false, valid: true, issues: [] },
        aud: { present: false, valid: true, issues: [] },
        exp: { present: false, valid: true, issues: [] },
        nbf: { present: false, valid: true, issues: [] },
        iat: { present: false, valid: true, issues: [] },
        jti: { present: false, valid: true, issues: [] },
      },
      semanticIssues: [],
      privilegeAnalysis: {
        hasWildcard: false,
        wildcardClaims: [],
        privilegeLevel: 'unknown', // New status for JWE
        overScopedClaims: [],
        suspiciousPatterns: []
      },
      contextValidation: {
        issuerMatchesDomain: null,
        audienceIsValid: null,
        audienceHasWildcard: false,
        crossDomainUsage: false,
        contextIssues: []
      },
      claimCoverage: {
        standardClaimCount: 0,
        customClaimCount: 0,
        totalClaimCount: 0,
        coverageScore: 100, // Unknown, assume OK to avoid noise
        missingRecommended: [],
        unusualClaims: []
      },
      oidcCompliance: {
        isOIDC: false,
        missingRequiredClaims: [],
        complianceScore: 0,
        issues: ['Payload is encrypted (JWE) - Cannot verify OIDC compliance']
      },
      tokenBinding: {
        isBound: false,
        mechanism: 'unknown',
        issues: ['Cannot analyze binding of encrypted token']
      }
    };
  }

  // Standard Logic for JWS (Visible Payload)
  const standardClaims = analyzeStandardClaims(payload);
  const semanticIssues = detectSemanticIssues(payload, header);
  const privilegeAnalysis = analyzePrivileges(payload);
  const contextValidation = validateContext(payload, domain);
  const claimCoverage = analyzeClaimCoverage(payload);
  
  // New Features
  const oidcCompliance = analyzeOIDCCompliance(payload);
  const tokenBinding = analyzeTokenBinding(payload);

  return {
    standardClaims,
    semanticIssues,
    privilegeAnalysis,
    contextValidation,
    claimCoverage,
    oidcCompliance,
    tokenBinding
  };
};

/**
 * تحلیل Claimهای استاندارد
 */
const analyzeStandardClaims = (payload: any): IStandardClaimStatus => {
  const now = Date.now() / 1000;

  return {
    iss: {
      present: 'iss' in payload,
      value: payload.iss,
      valid: typeof payload.iss === 'string' && payload.iss.length > 0,
      issues: !payload.iss ? ['Missing issuer'] : []
    },
    sub: {
      present: 'sub' in payload,
      value: payload.sub,
      valid: typeof payload.sub === 'string' && payload.sub.length > 0,
      issues: !payload.sub ? ['Missing subject'] : []
    },
    aud: {
      present: 'aud' in payload,
      value: payload.aud,
      valid: payload.aud !== undefined && payload.aud !== null,
      issues: analyzeAudienceIssues(payload.aud)
    },
    exp: {
      present: 'exp' in payload,
      value: payload.exp,
      valid: typeof payload.exp === 'number' && payload.exp > now,
      issues: analyzeExpirationIssues(payload.exp, payload.iat, now)
    },
    nbf: {
      present: 'nbf' in payload,
      value: payload.nbf,
      valid: !payload.nbf || (typeof payload.nbf === 'number' && payload.nbf <= now),
      issues: payload.nbf && payload.nbf > now ? ['Token not yet valid'] : []
    },
    iat: {
      present: 'iat' in payload,
      value: payload.iat,
      valid: typeof payload.iat === 'number' && payload.iat <= now,
      issues: analyzeIssuedAtIssues(payload.iat, now)
    },
    jti: {
      present: 'jti' in payload,
      value: payload.jti,
      valid: typeof payload.jti === 'string' && payload.jti.length > 0,
      issues: !payload.jti ? ['Missing JWT ID - replay attacks possible'] : []
    }
  };
};

/**
 * تحلیل مشکلات audience
 */
const analyzeAudienceIssues = (aud: any): string[] => {
  const issues: string[] = [];
  
  if (!aud) {
    issues.push('Missing audience');
    return issues;
  }

  const audiences = Array.isArray(aud) ? aud : [aud];
  
  audiences.forEach(a => {
    if (typeof a === 'string') {
      if (a === '*') issues.push('Wildcard audience detected');
      if (a.includes('*')) issues.push(`Audience contains wildcard: ${a}`);
      if (a === 'all' || a === 'any') issues.push(`Overly broad audience: ${a}`);
    }
  });

  if (audiences.length > 5) {
    issues.push(`Too many audiences (${audiences.length}) - potential over-scoping`);
  }

  return issues;
};

/**
 * تحلیل مشکلات expiration
 */
const analyzeExpirationIssues = (exp: number | undefined, iat: number | undefined, now: number): string[] => {
  const issues: string[] = [];

  if (!exp) {
    issues.push('No expiration - token never expires');
    return issues;
  }

  if (exp <= now) {
    issues.push('Token is expired');
  }

  // اگر iat داریم
  if (iat) {
    const lifetime = exp - iat;
    if (lifetime > 86400 * 365) {
      issues.push(`Excessive lifetime: ${Math.floor(lifetime / 86400)} days`);
    } else if (lifetime > 86400 * 30) {
      issues.push(`Long lifetime: ${Math.floor(lifetime / 86400)} days`);
    }
  } else {
    // بدون iat، فقط exp
    const distanceFromNow = exp - now;
    if (distanceFromNow > 86400 * 365) {
      issues.push(`Expiration very far in future: ${Math.floor(distanceFromNow / 86400)} days`);
    }
  }

  return issues;
};

/**
 * تحلیل مشکلات issued at
 */
const analyzeIssuedAtIssues = (iat: number | undefined, now: number): string[] => {
  const issues: string[] = [];

  if (!iat) {
    issues.push('Missing issued-at timestamp');
    return issues;
  }

  if (iat > now + 300) { // 5 دقیقه tolerance
    issues.push('Token issued in the future');
  }

  const age = now - iat;
  if (age > 86400 * 365) {
    issues.push(`Token is very old: ${Math.floor(age / 86400)} days`);
  }

  return issues;
};

/**
 * تشخیص مشکلات semantic
 */
const detectSemanticIssues = (payload: any, _header: any): ISemanticIssue[] => {
  const issues: ISemanticIssue[] = [];

  // بررسی فیلدهای privilege
  const privilegeFields = ['scope', 'scopes', 'permissions', 'roles', 'role', 'grants', 'access'];
  
  privilegeFields.forEach(field => {
    if (payload[field]) {
      const value = payload[field];
      const valueStr = JSON.stringify(value);

      // Wildcard check
      if (valueStr.includes('*')) {
        issues.push({
          claim: field,
          issue: `Wildcard privilege detected in ${field}`,
          severity: 'high',
          recommendation: 'Use specific permissions instead of wildcards'
        });
      }

      // Over-scoped check
      if (Array.isArray(value) && value.length > 20) {
        issues.push({
          claim: field,
          issue: `Too many ${field} (${value.length}) - possible over-scoping`,
          severity: 'medium',
          recommendation: 'Review and minimize permissions'
        });
      }

      // Admin/root check
      DANGEROUS_PRIVILEGE_PATTERNS.forEach(({ pattern, description }) => {
        if (pattern.test(valueStr)) {
          issues.push({
            claim: field,
            issue: `${description} detected in ${field}`,
            severity: 'high',
            recommendation: 'Avoid overly privileged tokens'
          });
        }
      });
    }
  });

  // بررسی داده‌های حساس
  const sensitivePatterns = [
    { field: 'password', severity: 'critical' as const },
    { field: 'secret', severity: 'critical' as const },
    { field: 'api_key', severity: 'critical' as const },
    { field: 'private_key', severity: 'critical' as const },
    { field: 'credit_card', severity: 'critical' as const },
    { field: 'ssn', severity: 'low' as const },
    { field: 'national_id', severity: 'low' as const },
    { field: 'nationalid', severity: 'low' as const },
    { field: 'email', severity: 'low' as const },
    { field: 'phone', severity: 'low' as const },
    { field: 'mobile', severity: 'low' as const },
  ];

  Object.keys(payload).forEach(key => {
    const lowerKey = key.toLowerCase();
    sensitivePatterns.forEach(({ field, severity }) => {
      if (lowerKey.includes(field.toLowerCase())) {
        issues.push({
          claim: key,
          issue: `Potentially sensitive data in claim: ${key}`,
          severity,
          recommendation: 'Remove sensitive data from JWT payload'
        });
      }
    });
  });

  return issues;
};

/**
 * تحلیل Privileges
 */
const analyzePrivileges = (payload: any): IPrivilegeAnalysis => {
  const privilegeFields = ['scope', 'scopes', 'permissions', 'roles', 'role', 'grants', 'access', 'authorities'];
  
  let hasWildcard = false;
  const wildcardClaims: string[] = [];
  const overScopedClaims: string[] = [];
  const suspiciousPatterns: string[] = [];
  let privilegeLevel: 'minimal' | 'standard' | 'elevated' | 'admin' | 'superuser' | 'unknown' = 'minimal';

  privilegeFields.forEach(field => {
    if (payload[field]) {
      const value = payload[field];
      const valueStr = JSON.stringify(value).toLowerCase();

      // Wildcard detection
      if (valueStr.includes('*')) {
        hasWildcard = true;
        wildcardClaims.push(field);
      }

      // Privilege level detection
      if (valueStr.includes('superuser') || valueStr.includes('root')) {
        privilegeLevel = 'superuser';
      } else if (valueStr.includes('admin') && privilegeLevel !== 'superuser') {
        privilegeLevel = 'admin';
      } else if ((valueStr.includes('write') || valueStr.includes('delete')) && 
                 privilegeLevel !== 'superuser' && privilegeLevel !== 'admin') {
        privilegeLevel = 'elevated';
      } else if (privilegeLevel === 'minimal') {
        privilegeLevel = 'standard';
      }

      // Over-scoping
      if (Array.isArray(value) && value.length > 10) {
        overScopedClaims.push(field);
      }

      // Suspicious patterns
      DANGEROUS_PRIVILEGE_PATTERNS.forEach(({ pattern, description }) => {
        if (pattern.test(valueStr)) {
          suspiciousPatterns.push(`${field}: ${description}`);
        }
      });
    }
  });

  // Direct admin claims
  if (payload.admin === true || payload.is_admin === true || payload.isAdmin === true) {
    privilegeLevel = 'admin';
    suspiciousPatterns.push('Direct admin flag in payload');
  }

  return {
    hasWildcard,
    wildcardClaims,
    privilegeLevel,
    overScopedClaims,
    suspiciousPatterns
  };
};

/**
 * اعتبارسنجی Context
 */
const validateContext = (payload: any, domain: string): IContextValidation => {
  const issues: string[] = [];
  let issuerMatchesDomain: boolean | null = null;
  let audienceIsValid: boolean | null = null;
  let audienceHasWildcard = false;
  let crossDomainUsage = false;

  // Issuer validation
  if (payload.iss) {
    try {
      const issuerDomain = new URL(payload.iss).hostname;
      issuerMatchesDomain = issuerDomain === domain || 
                           domain.endsWith('.' + issuerDomain) ||
                           issuerDomain.endsWith('.' + domain);
      
      if (!issuerMatchesDomain) {
        issues.push(`Issuer domain (${issuerDomain}) doesn't match request domain (${domain})`);
        crossDomainUsage = true;
      }
    } catch {
      // iss is not a URL
      issuerMatchesDomain = payload.iss.includes(domain);
    }
  }

  // Audience validation
  if (payload.aud) {
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    
    audiences.forEach((aud: any) => {
      if (typeof aud === 'string') {
        if (aud === '*' || aud.includes('*')) {
          audienceHasWildcard = true;
          issues.push('Audience contains wildcard');
        }
        
        try {
          const audDomain = new URL(aud).hostname;
          if (audDomain !== domain) {
            crossDomainUsage = true;
          }
        } catch {
          // aud is not a URL
        }
      }
    });

    audienceIsValid = !audienceHasWildcard && audiences.length > 0;
  }

  return {
    issuerMatchesDomain,
    audienceIsValid,
    audienceHasWildcard,
    crossDomainUsage,
    contextIssues: issues
  };
};

/**
 * تحلیل Claim Coverage
 */
const analyzeClaimCoverage = (payload: any): IClaimCoverage => {
  const payloadKeys = Object.keys(payload);
  
  const standardClaimCount = payloadKeys.filter(k => STANDARD_CLAIMS.includes(k)).length;
  const customClaimCount = payloadKeys.filter(k => !STANDARD_CLAIMS.includes(k)).length;
  const totalClaimCount = payloadKeys.length;

  // Missing recommended claims
  const missingRecommended = RECOMMENDED_CLAIMS.filter(c => !payloadKeys.includes(c));

  // Unusual claims (non-standard with suspicious names)
  const unusualPatterns = ['_', '__', 'internal', 'debug', 'test', 'temp'];
  const unusualClaims = payloadKeys.filter(k => 
    !STANDARD_CLAIMS.includes(k) && 
    unusualPatterns.some(p => k.toLowerCase().includes(p))
  );

  // Coverage score
  const recommendedPresent = RECOMMENDED_CLAIMS.filter(c => payloadKeys.includes(c)).length;
  const coverageScore = Math.round((recommendedPresent / RECOMMENDED_CLAIMS.length) * 100);

  return {
    standardClaimCount,
    customClaimCount,
    totalClaimCount,
    coverageScore,
    missingRecommended,
    unusualClaims
  };
};

/**
 * (NEW) تحلیل انطباق با OIDC
 */
const analyzeOIDCCompliance = (payload: any): IOIDCAnalysis => {
  // Required claims for strict OIDC ID Token
  const required = ['iss', 'sub', 'aud', 'exp', 'iat'];
  const missing = required.filter(k => !(k in payload));
  
  const issues: string[] = [];
  
  if (missing.length > 0) {
    issues.push(`Missing OIDC required claims: ${missing.join(', ')}`);
  }

  // OIDC Specific rules
  if (payload.iss && !/^https?:\/\//.test(payload.iss)) {
    issues.push('Issuer (iss) should be a URL in OIDC');
  }

  // Nonce is required for implicit flow, good practice elsewhere
  if (!payload.nonce && payload.at_hash) {
    issues.push('Nonce missing but access token hash present');
  }

  // Calculate generic score
  const score = Math.max(0, 100 - (missing.length * 20));

  return {
    isOIDC: missing.length === 0, // Simplified heuristics
    missingRequiredClaims: missing,
    complianceScore: score,
    issues
  };
};

/**
 * (NEW) تحلیل اتصال توکن (Binding)
 */
const analyzeTokenBinding = (payload: any): ITokenBindingAnalysis => {
  let mechanism: ITokenBindingAnalysis['mechanism'] = 'none';
  let isBound = false;
  const issues: string[] = [];

  // 1. Confirmation Claim (cnf) - RFC 7800
  if (payload.cnf) {
    isBound = true;
    mechanism = 'cnf';
    if (payload.cnf.x5t) mechanism = 'mtls'; // Mutual TLS
  }

  // 2. DPoP (Demonstration of Proof-of-Possession)
  if (payload.dpop_jkt) {
    isBound = true;
    mechanism = 'dpop';
  }

  if (!isBound) {
    issues.push('Token is not bound to a client/session (Bearer Token)');
    issues.push('Vulnerable to replay attacks if stolen');
  } else {
    issues.push(`Token is bound using ${mechanism}`);
  }

  return {
    isBound,
    mechanism,
    issues
  };
};

/**
 * تبدیل semantic issues به security issues با نگاشت استانداردها
 */
export const semanticToSecurityIssues = (analysis: IClaimAnalysis): ISecurityIssue[] => {
  const issues: ISecurityIssue[] = [];

  // Skip deep semantic analysis if privilege level is unknown (e.g., JWE)
  if (analysis.privilegeAnalysis.privilegeLevel === 'unknown') {
    return issues;
  }

  // از semantic issues
  analysis.semanticIssues.forEach(si => {
    let asvs: string[] = ['V2.1.5'];
    let jwtBcp: string[] = ['Claims Validation'];

    if (si.issue.toLowerCase().includes('sensitive')) {
       asvs = ['V3.3.1', 'V2.1.5'];
       jwtBcp = ['Private Claims'];
    } else if (si.issue.toLowerCase().includes('wildcard') || si.issue.toLowerCase().includes('privilege')) {
       asvs = ['V4.1.1'];
       jwtBcp = ['Claims Validation'];
    }

    issues.push({
      severity: si.severity,
      code: `SEMANTIC_${si.claim.toUpperCase()}`,
      message: si.issue,
      description: si.recommendation,
      confidence: 80,
      weight: si.severity === 'critical' ? 25 : si.severity === 'high' ? 15 : si.severity === 'medium' ? 8 : 3,
      standards: { asvs, jwtBcp }
    });
  });

  // از privilege analysis
  if (analysis.privilegeAnalysis.hasWildcard) {
    issues.push({
      severity: 'high',
      code: 'PRIVILEGE_WILDCARD',
      message: `Wildcard privileges in: ${analysis.privilegeAnalysis.wildcardClaims.join(', ')}`,
      description: 'Wildcard permissions grant excessive access',
      confidence: 95,
      weight: 18,
      standards: { asvs: ['V4.1.1'], jwtBcp: ['Claims Validation'] }
    });
  }

  if (analysis.privilegeAnalysis.privilegeLevel === 'superuser') {
    issues.push({
      severity: 'high',
      code: 'PRIVILEGE_SUPERUSER',
      message: 'Superuser/root level privileges detected',
      description: 'Token has maximum privilege level',
      confidence: 90,
      weight: 20,
      standards: { asvs: ['V4.1.1'], jwtBcp: ['Claims Validation'] }
    });
  }

  analysis.privilegeAnalysis.suspiciousPatterns.forEach(pattern => {
    issues.push({
      severity: 'medium',
      code: 'PRIVILEGE_SUSPICIOUS',
      message: pattern,
      description: 'Suspicious privilege pattern detected',
      confidence: 70,
      weight: 10,
      standards: { asvs: ['V4.1.1'], jwtBcp: ['Claims Validation'] }
    });
  });

  // از context validation
  if (analysis.contextValidation.issuerMatchesDomain === false) {
    issues.push({
      severity: 'medium',
      code: 'CONTEXT_ISSUER_MISMATCH',
      message: 'Token issuer does not match request domain',
      description: 'Token may be used across domains or misconfigured',
      confidence: 75,
      weight: 10,
      standards: { asvs: ['V2.1.7'], jwtBcp: ['Issuer Check'] }
    });
  }

  if (analysis.contextValidation.audienceHasWildcard) {
    issues.push({
      severity: 'high',
      code: 'CONTEXT_AUDIENCE_WILDCARD',
      message: 'Audience contains wildcard',
      description: 'Token accepted by any audience',
      confidence: 95,
      weight: 15,
      standards: { asvs: ['V2.1.6'], jwtBcp: ['Audience Check'] }
    });
  }

  // از claim coverage
  if (analysis.claimCoverage.coverageScore < 40) {
    issues.push({
      severity: 'low',
      code: 'COVERAGE_LOW',
      message: `Low claim coverage (${analysis.claimCoverage.coverageScore}%)`,
      description: `Missing: ${analysis.claimCoverage.missingRecommended.join(', ')}`,
      confidence: 100,
      weight: 5,
      standards: { asvs: ['V2.1.5'], jwtBcp: ['Claims Validation'] }
    });
  }

  if (analysis.claimCoverage.unusualClaims.length > 0) {
    issues.push({
      severity: 'info',
      code: 'COVERAGE_UNUSUAL',
      message: `Unusual claims: ${analysis.claimCoverage.unusualClaims.join(', ')}`,
      description: 'Non-standard claims with suspicious naming',
      confidence: 60,
      weight: 2,
      standards: { asvs: ['V5.3.1'], jwtBcp: ['Claims Validation'] }
    });
  }

  // OIDC Issues
  if (!analysis.oidcCompliance.isOIDC) {
     issues.push({
       severity: 'low',
       code: 'OIDC_NON_COMPLIANT',
       message: 'Not fully OIDC compliant',
       description: analysis.oidcCompliance.issues.join('. '),
       confidence: 50, // Might not aim to be OIDC
       weight: 3,
       standards: { asvs: ['V2.1.1'], jwtBcp: ['Standards Compliance'] }
     });
  }

  // Token Binding Issues
  if (!analysis.tokenBinding.isBound) {
    issues.push({
      severity: 'medium',
      code: 'TOKEN_NOT_BOUND',
      message: 'Token not bound to client (Bearer)',
      description: 'If stolen, this token can be replayed anywhere. Consider DPoP or mTLS.',
      confidence: 90,
      weight: 12,
      standards: { asvs: ['V2.3.2'], jwtBcp: ['Token Binding'] }
    });
  }

  return issues;
};