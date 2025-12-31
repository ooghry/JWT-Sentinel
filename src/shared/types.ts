// ==================== Base Types ====================

export interface IJWTHeader {
  alg: string;
  enc?: string; // JWE encryption algorithm (e.g. A128CBC-HS256)
  typ?: string;
  kid?: string;
  jku?: string;
  x5u?: string;
  jwk?: any;
  cty?: string; // Content Type (e.g. "JWT" for Nested JWT)
  zip?: string; // Compression algorithm
  crit?: string[]; // Critical headers
  [key: string]: any;
}

export interface ISecurityStandards {
  asvs?: string[];    // OWASP ASVS Codes (e.g., "V6.2.4", "V2.1.5")
  jwtBcp?: string[];  // JWT Best Current Practices (e.g., "Untrusted Header Parameters")
}

export interface ISecurityIssue {
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  code: string;
  message: string;
  description?: string;
  confidence: number; // 0-100
  weight: number; // برای محاسبه risk score
  standards?: ISecurityStandards; // Added for OWASP/BCP mapping
}

// کانتکست اضافه برای اطلاعاتی که در خود توکن نیست (مثل فلگ کوکی)
export interface ITokenContext {
  cookie?: {
    httpOnly: boolean;
    secure: boolean;
    sameSite: string; // "no_restriction" | "lax" | "strict" | "unspecified"
  };
}

export interface ITokenData {
  id: string;
  tokenType: 'JWS' | 'JWE'; // نوع توکن (امضا شده یا رمزنگاری شده)
  raw: string;
  fingerprint: string; // hash of header+payload
  header: IJWTHeader;
  payload: any;
  signature: string; // In JWE this is Authentication Tag
  domain: string;
  url: string;
  method: string;
  timestamp: number;
  source: TokenSource;
  securityIssues: ISecurityIssue[];
  riskScore: IRiskScore;
  timeline: ITokenTimeline;
  claimAnalysis: IClaimAnalysis;
  correlationId?: string; // گروه توکن‌های مرتبط
}

export type TokenSource = 
  | 'Header' 
  | 'Cookie' 
  | 'LocalStorage' 
  | 'SessionStorage' 
  | 'URL Parameter' 
  | 'Request Body' 
  | 'Response Body'
  | 'WebSocket';

// ==================== Risk Scoring ====================

export interface IRiskScore {
  total: number; // 0-100
  breakdown: {
    algorithm: number;
    claims: number;
    storage: number;
    semantics: number;
    expiration: number;
    correlation: number;
  };
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
}

// ==================== Timeline & Lifecycle ====================
export interface IUrlSeenEvent {
  url: string;
  timestamp: number;
  source: TokenSource;
}

export interface ITokenTimeline {
  firstSeen: number;
  lastSeen: number;
  usageCount: number;
  seenInSources: TokenSource[];
  seenInUrls: string[];
  urlHistory: IUrlSeenEvent[];
  isRotated: boolean;
  rotationHistory: IRotationEvent[];
  lifespanAnalysis: ILifespanAnalysis;
}

export interface IRotationEvent {
  timestamp: number;
  oldFingerprint: string;
  newFingerprint: string;
  changedClaims: string[];
}

export interface ILifespanAnalysis {
  issuedAt?: number;
  expiresAt?: number;
  totalLifespan?: number; // seconds
  remainingLife?: number; // seconds
  lifespanCategory: 'short' | 'medium' | 'long' | 'excessive' | 'unknown';
  isExpired: boolean;
  usedAfterExpiry: boolean;
  expiryDistanceFromNow: number; // seconds (negative if expired)
}

// ==================== Correlation ====================

export interface ITokenCorrelation {
  groupId: string;
  tokens: string[]; // token IDs
  correlationType: CorrelationType;
  confidence: number;
  description: string;
  implications: string[];
}

export type CorrelationType = 
  | 'same_payload_different_sig'
  | 'same_subject_different_tokens'
  | 'jti_reuse'
  | 'exp_only_change'
  | 'token_rotation'
  | 'request_response_echo'
  | 'cross_endpoint_reuse'
  | 'cross_domain_leakage'
  | 'refresh_token_chain';

export interface ITokenGroup {
  groupId: string;
  fingerprint: string;
  payloadHash: string;
  tokens: ITokenData[];
  correlations: ITokenCorrelation[];
  primaryToken: string; // ID of first seen
  statistics: IGroupStatistics;
}

export interface IGroupStatistics {
  totalUsage: number;
  uniqueEndpoints: number;
  uniqueDomains: number;
  sources: TokenSource[];
  timeSpan: number; // ms between first and last
  isActive: boolean; // still being used
}

// ==================== Claim Analysis ====================

export interface IClaimAnalysis {
  standardClaims: IStandardClaimStatus;
  semanticIssues: ISemanticIssue[];
  privilegeAnalysis: IPrivilegeAnalysis;
  contextValidation: IContextValidation;
  claimCoverage: IClaimCoverage;
  oidcCompliance: IOIDCAnalysis;
  tokenBinding: ITokenBindingAnalysis;
}

export interface IStandardClaimStatus {
  iss: { present: boolean; value?: string; valid: boolean; issues: string[] };
  sub: { present: boolean; value?: string; valid: boolean; issues: string[] };
  aud: { present: boolean; value?: string | string[]; valid: boolean; issues: string[] };
  exp: { present: boolean; value?: number; valid: boolean; issues: string[] };
  nbf: { present: boolean; value?: number; valid: boolean; issues: string[] };
  iat: { present: boolean; value?: number; valid: boolean; issues: string[] };
  jti: { present: boolean; value?: string; valid: boolean; issues: string[] };
}

export interface ISemanticIssue {
  claim: string;
  issue: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  recommendation: string;
}

export interface IPrivilegeAnalysis {
  hasWildcard: boolean;
  wildcardClaims: string[];
  privilegeLevel: 'minimal' | 'standard' | 'elevated' | 'admin' | 'superuser' | 'unknown'; // "unknown" added for JWE
  overScopedClaims: string[];
  suspiciousPatterns: string[];
}

export interface IContextValidation {
  issuerMatchesDomain: boolean | null;
  audienceIsValid: boolean | null;
  audienceHasWildcard: boolean;
  crossDomainUsage: boolean;
  contextIssues: string[];
}

export interface IClaimCoverage {
  standardClaimCount: number;
  customClaimCount: number;
  totalClaimCount: number;
  coverageScore: number; // 0-100
  missingRecommended: string[];
  unusualClaims: string[];
}

// OIDC Analysis
export interface IOIDCAnalysis {
  isOIDC: boolean;
  missingRequiredClaims: string[];
  complianceScore: number;
  issues: string[];
}

// Token Binding Analysis
export interface ITokenBindingAnalysis {
  isBound: boolean;
  mechanism: 'none' | 'dpop' | 'mtls' | 'cnf' | 'unknown';
  issues: string[];
}

// ==================== Diff & Change Detection ====================

export interface IPayloadDiff {
  tokenA: string; // ID
  tokenB: string; // ID
  addedClaims: string[];
  removedClaims: string[];
  changedClaims: IClaimChange[];
  unchangedClaims: string[];
  mutableClaims: string[];
  immutableClaims: string[];
  diffScore: number; // 0-100 (0 = identical)
}

export interface IClaimChange {
  claim: string;
  oldValue: any;
  newValue: any;
  changeType: 'value' | 'type' | 'structure';
  isSuspicious: boolean;
  reason?: string;
}

// ==================== Filter & UI ====================

export interface IFilterOptions {
  searchTerm: string;
  domain: string;
  source: string;
  severity: string;
  hasIssues: 'all' | 'yes' | 'no';
  expiredOnly: boolean;
  minRiskScore: number;
  maxRiskScore: number;
  correlatedOnly: boolean;
  timeRange: 'all' | '1h' | '24h' | '7d' | '30d';
}

export interface IRepeaterRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
  token: string;
}

export interface IRepeaterResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  contentType: string;
  duration: number;
  error?: string;
}

export interface IExportData {
  exportDate: string;
  version: string;
  totalTokens: number;
  tokens: ITokenData[];
  correlations: ITokenCorrelation[];
  groups: ITokenGroup[];
}

// ==================== Analysis Store ====================

export interface IAnalysisStore {
  tokens: ITokenData[];
  groups: Map<string, ITokenGroup>;
  correlations: ITokenCorrelation[];
  jtiRegistry: Map<string, string[]>; // jti -> token IDs
  fingerprintRegistry: Map<string, string[]>; // fingerprint -> token IDs
  subjectRegistry: Map<string, string[]>; // sub -> token IDs
  domainRegistry: Map<string, string[]>; // domain -> token IDs
}